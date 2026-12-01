"""
Automated tests for the shop.   Run them with:   python test_app.py

"""
import io
import os
import tempfile
import unittest

import app as shop

# The first bytes of a real PNG picture (enough for the shop to accept it).
PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 50


class ShopTests(unittest.TestCase):

    def setUp(self):
        """Runs before every test: make a fresh database and a fresh browser."""
        folder = tempfile.mkdtemp()
        shop.DATABASE = os.path.join(folder, "test.db")
        shop.UPLOAD_FOLDER = os.path.join(folder, "uploads")
        os.makedirs(shop.UPLOAD_FOLDER)
        with shop.app.app_context():
            shop.setup_database()
        self.browser = shop.app.test_client()

    # ---- small helpers used by the tests ------------------------------------
    def get_token(self, browser):
        """Every form needs the secret CSRF token, so fetch one first."""
        browser.get("/login")
        with browser.session_transaction() as session:
            return session["csrf_token"]

    def post(self, url, data=None, browser=None, **extra):
        """Send a form, including the CSRF token, like a real browser would."""
        browser = browser or self.browser
        data = dict(data or {})
        data["csrf_token"] = self.get_token(browser)
        return browser.post(url, data=data, **extra)

    def login(self, username, password, browser=None):
        return self.post("/login", {"username": username, "password": password}, browser)

    def new_browser(self, username, password):
        """A second, separate browser that is already logged in."""
        browser = shop.app.test_client()
        self.login(username, password, browser)
        return browser

    def look_up(self, sql, values=()):
        """Read straight from the database to check what really happened."""
        with shop.app.app_context():
            return shop.query(sql, values)

    def product_id(self, name):
        return self.look_up("SELECT id FROM products WHERE name = ?", (name,))[0]["id"]

    def count(self, table):
        return len(self.look_up("SELECT * FROM " + table))

    # ---- accounts ------------------------------------------------------------
    def test_register_then_login(self):
        response = self.post("/register", {"username": "newuser", "password": "Passw0rdOK"})
        self.assertEqual(response.status_code, 302)                    # sent on to the login page
        self.login("newuser", "Passw0rdOK")
        self.assertIn(b"newuser", self.browser.get("/").data)          # name shown in the menu

    def test_bad_usernames_and_passwords_are_refused(self):
        bad_logins = [("ab", "Passw0rdOK"),               # username too short
                      ("bad name!", "Passw0rdOK"),        # forbidden characters
                      ("good_name", "short1"),            # password too short
                      ("good_name", "nonumbersatall")]    # password has no number
        for username, password in bad_logins:
            self.post("/register", {"username": username, "password": password})
        self.assertEqual(self.count("users"), 3)                       # only the 3 test accounts exist

    def test_duplicate_username_is_refused(self):
        self.post("/register", {"username": "ADMIN", "password": "Passw0rdOK"})
        self.assertEqual(self.count("users"), 3)

    def test_passwords_are_stored_hashed(self):
        for user in self.look_up("SELECT password_hash FROM users"):
            self.assertTrue(user["password_hash"].startswith("pbkdf2:sha256:"))

    def test_login_errors_do_not_reveal_which_part_was_wrong(self):
        wrong_password = self.login("customer", "wrongpass1").data
        unknown_user = self.login("nobody", "wrongpass1").data
        self.assertIn(b"Invalid username or password", wrong_password)
        self.assertIn(b"Invalid username or password", unknown_user)

    def test_account_locks_after_five_wrong_passwords(self):
        for i in range(5):
            self.login("customer", "wrongpass1")
        response = self.login("customer", "Customer#2026pass")         # right password, but locked
        self.assertNotIn(b"Welcome", response.data)

    def test_logout_ends_the_session(self):
        self.login("customer", "Customer#2026pass")
        self.post("/logout")
        self.assertEqual(self.browser.get("/orders").status_code, 302)  # sent back to log in

    def test_session_cookie_is_httponly_and_samesite(self):
        cookie = self.login("customer", "Customer#2026pass").headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

    # ---- CSRF ----------------------------------------------------------------
    def test_form_without_csrf_token_is_refused(self):
        response = self.browser.post("/login", data={"username": "customer", "password": "Customer#2026pass"})
        self.assertEqual(response.status_code, 400)

    def test_form_with_wrong_csrf_token_is_refused(self):
        self.get_token(self.browser)
        response = self.browser.post("/login", data={"username": "customer", "password": "Customer#2026pass",
                                                     "csrf_token": "wrong"})
        self.assertEqual(response.status_code, 400)

    # ---- searching and SQL injection ------------------------------------------
    def test_search_finds_the_right_products(self):
        page = self.browser.get("/?q=lamp").data
        self.assertIn(b"Retro Desk Lamp", page)
        self.assertNotIn(b"Wireless Mouse", page)

    def test_sql_injection_does_nothing(self):
        page = self.browser.get("/?q=' OR 1=1 --").data                # would list everything if it worked
        self.assertNotIn(b"Wireless Mouse", page)
        self.browser.get("/?q=%27%3B+DROP+TABLE+users%3B--")           # would delete the users table
        self.assertEqual(self.count("users"), 3)
        response = self.login("admin' --", "x")                        # classic login bypass attempt
        self.assertNotIn(b"Welcome", response.data)

    def test_product_page_and_missing_product(self):
        pid = self.product_id("Wireless Mouse")
        self.assertIn(b"Wireless Mouse", self.browser.get("/product/%d" % pid).data)
        self.assertEqual(self.browser.get("/product/9999").status_code, 404)

    # ---- buying -----------------------------------------------------------------
    def test_must_be_logged_in_to_buy(self):
        pid = self.product_id("Wireless Mouse")
        response = self.post("/product/%d/buy" % pid, {"quantity": "1"})
        self.assertIn("/login", response.headers["Location"])
        self.assertEqual(self.count("orders"), 0)

    def test_price_comes_from_the_server_and_quantity_is_checked(self):
        pid = self.product_id("Wireless Mouse")                        # costs 12.50
        self.login("customer", "Customer#2026pass")
        self.post("/product/%d/buy" % pid, {"quantity": "2", "price": "1"})   # the fake price is ignored
        self.assertEqual(self.look_up("SELECT total_pence FROM orders")[0]["total_pence"], 2500)
        self.post("/product/%d/buy" % pid, {"quantity": "999"})
        self.post("/product/%d/buy" % pid, {"quantity": "abc"})
        self.assertEqual(self.count("orders"), 1)                      # the two bad orders were refused

    def test_seller_cannot_buy_their_own_product(self):
        pid = self.product_id("Wireless Mouse")
        self.login("seller", "Seller#2026pass")
        self.post("/product/%d/buy" % pid, {"quantity": "1"})
        self.assertEqual(self.count("orders"), 0)

    def test_customers_only_see_their_own_orders(self):
        pid = self.product_id("Wireless Mouse")
        customer = self.new_browser("customer", "Customer#2026pass")
        self.post("/product/%d/buy" % pid, {"quantity": "1"}, customer)
        self.post("/register", {"username": "carol", "password": "Carol12345"})
        carol = self.new_browser("carol", "Carol12345")
        self.assertIn(b"You have not bought anything yet", carol.get("/orders").data)

    # ---- reviews ----------------------------------------------------------------
    def test_review_needs_login_and_a_purchase(self):
        pid = self.product_id("Wireless Mouse")
        response = self.post("/product/%d/review" % pid, {"rating": "5", "body": "great"})
        self.assertIn("/login", response.headers["Location"])          # not logged in
        self.login("customer", "Customer#2026pass")
        response = self.post("/product/%d/review" % pid, {"rating": "5", "body": "great"})
        self.assertEqual(response.status_code, 403)                    # logged in, but never bought it
        self.assertEqual(self.count("reviews"), 0)

    def test_review_after_purchase_works_only_once(self):
        pid = self.product_id("Wireless Mouse")
        self.login("customer", "Customer#2026pass")
        self.post("/product/%d/buy" % pid, {"quantity": "1"})
        self.post("/product/%d/review" % pid, {"rating": "4", "body": "Nice"})
        self.post("/product/%d/review" % pid, {"rating": "1", "body": "Second try"})
        self.assertEqual(self.count("reviews"), 1)

    def test_bad_reviews_are_refused(self):
        pid = self.product_id("Wireless Mouse")
        self.login("customer", "Customer#2026pass")
        self.post("/product/%d/buy" % pid, {"quantity": "1"})
        self.post("/product/%d/review" % pid, {"rating": "9", "body": "rating too high"})
        self.post("/product/%d/review" % pid, {"rating": "3", "body": ""})
        self.post("/product/%d/review" % pid, {"rating": "3", "body": "x" * 1001})
        self.assertEqual(self.count("reviews"), 0)

    def test_review_formatting_works_and_scripts_are_harmless(self):
        pid = self.product_id("Wireless Mouse")
        self.login("customer", "Customer#2026pass")
        self.post("/product/%d/buy" % pid, {"quantity": "1"})
        review = "**Bold** and *italic*\n- one\n- two\n<script>alert(1)</script>"
        self.post("/product/%d/review" % pid, {"rating": "5", "body": review})
        page = self.browser.get("/product/%d" % pid).data
        self.assertIn(b"<strong>Bold</strong>", page)
        self.assertIn(b"<em>italic</em>", page)
        self.assertIn(b"<li>one</li>", page)
        self.assertNotIn(b"<script>alert", page)                       # the real tag is NOT there
        self.assertIn(b"&lt;script&gt;", page)                         # it is shown as plain text

    # ---- sellers ------------------------------------------------------------------
    def test_user_can_become_a_seller(self):
        self.login("customer", "Customer#2026pass")
        self.post("/become-seller")
        role = self.look_up("SELECT role FROM users WHERE username = 'customer'")[0]["role"]
        self.assertEqual(role, "seller")

    def test_normal_user_cannot_open_seller_pages(self):
        self.login("customer", "Customer#2026pass")
        self.assertEqual(self.browser.get("/seller").status_code, 403)
        self.assertEqual(self.browser.get("/products/new").status_code, 403)

    def test_seller_can_create_and_edit_a_product(self):
        self.login("seller", "Seller#2026pass")
        self.post("/products/new", {"name": "Test Item", "description": "A test item", "price": "5.50"})
        pid = self.product_id("Test Item")
        self.post("/products/%d/edit" % pid, {"name": "Test Item 2", "description": "Changed text", "price": "6.00"})
        row = self.look_up("SELECT * FROM products WHERE id = ?", (pid,))[0]
        self.assertEqual(row["name"], "Test Item 2")
        self.assertEqual(row["price_pence"], 600)

    def test_bad_product_forms_are_refused(self):
        self.login("seller", "Seller#2026pass")
        before = self.count("products")
        for price in ["-1", "0", "abc", "1.999", "99999"]:
            self.post("/products/new", {"name": "Bad", "description": "Some text", "price": price})
        self.post("/products/new", {"name": "x", "description": "Some text", "price": "1.00"})   # name too short
        self.assertEqual(self.count("products"), before)

    def test_seller_cannot_change_another_sellers_product(self):
        self.post("/register", {"username": "seller2", "password": "Passw0rdOK"})
        seller2 = self.new_browser("seller2", "Passw0rdOK")
        self.post("/become-seller", browser=seller2)
        pid = self.product_id("Wireless Mouse")                        # belongs to the user 'seller'
        self.assertEqual(seller2.get("/products/%d/edit" % pid).status_code, 403)
        edit = self.post("/products/%d/edit" % pid,
                         {"name": "Hacked", "description": "Hacked!!", "price": "0.01"}, seller2)
        self.assertEqual(edit.status_code, 403)
        self.assertEqual(self.post("/products/%d/toggle" % pid, browser=seller2).status_code, 403)
        name = self.look_up("SELECT name FROM products WHERE id = ?", (pid,))[0]["name"]
        self.assertEqual(name, "Wireless Mouse")                       # unchanged

    def test_seller_only_sees_sales_of_their_own_products(self):
        self.post("/register", {"username": "seller2", "password": "Passw0rdOK"})
        seller2 = self.new_browser("seller2", "Passw0rdOK")
        self.post("/become-seller", browser=seller2)
        self.post("/products/new", {"name": "Seller2 Thing", "description": "Other seller", "price": "3.00"}, seller2)
        customer = self.new_browser("customer", "Customer#2026pass")
        self.post("/product/%d/buy" % self.product_id("Wireless Mouse"), {"quantity": "1"}, customer)
        self.post("/product/%d/buy" % self.product_id("Seller2 Thing"), {"quantity": "1"}, customer)
        page_of_seller = self.new_browser("seller", "Seller#2026pass").get("/seller").data
        page_of_seller2 = seller2.get("/seller").data
        self.assertIn(b"Wireless Mouse", page_of_seller)
        self.assertNotIn(b"Seller2 Thing", page_of_seller)
        self.assertIn(b"Seller2 Thing", page_of_seller2)
        self.assertNotIn(b"Wireless Mouse", page_of_seller2)

    def test_hidden_product_disappears_and_cannot_be_bought(self):
        pid = self.product_id("Wireless Mouse")
        seller = self.new_browser("seller", "Seller#2026pass")
        self.post("/products/%d/toggle" % pid, browser=seller)
        self.assertNotIn(b"Wireless Mouse", self.browser.get("/").data)
        customer = self.new_browser("customer", "Customer#2026pass")
        response = self.post("/product/%d/buy" % pid, {"quantity": "1"}, customer)
        self.assertEqual(response.status_code, 404)

    # ---- pictures -------------------------------------------------------------------
    def upload(self, file_name, file_bytes):
        """Log in as the seller and try to list a product with this picture."""
        self.login("seller", "Seller#2026pass")
        form = {"name": "Pic Item", "description": "Has a picture", "price": "2.00",
                "image": (io.BytesIO(file_bytes), file_name)}
        return self.post("/products/new", form, content_type="multipart/form-data")

    def test_real_picture_is_saved_with_a_random_name(self):
        self.upload("holiday photo.png", PNG_BYTES)
        saved_name = self.look_up("SELECT image FROM products WHERE name = 'Pic Item'")[0]["image"]
        self.assertRegex(saved_name, r"^[0-9a-f]{32}\.png$")           # not the name the user chose
        self.assertEqual(self.browser.get("/uploads/" + saved_name).status_code, 200)

    def test_pages_still_load_when_a_product_has_a_picture(self):
        self.upload("photo.png", PNG_BYTES)
        pid = self.product_id("Pic Item")
        saved_name = self.look_up("SELECT image FROM products WHERE id = ?", (pid,))[0]["image"]
        home = self.browser.get("/")
        detail = self.browser.get("/product/%d" % pid)
        self.assertEqual(home.status_code, 200)
        self.assertEqual(detail.status_code, 200)
        self.assertIn(saved_name.encode(), home.data)                  # the picture is shown in the list
        self.assertIn(saved_name.encode(), detail.data)                # ...and on the product page

    def test_fake_pictures_are_refused(self):
        self.upload("fake.png", b"this is plain text, not a picture")
        self.upload("page.html", b"<h1>not a picture</h1>")
        self.assertEqual(self.look_up("SELECT * FROM products WHERE name = 'Pic Item'"), [])

    def test_oversized_picture_is_refused(self):
        self.upload("big.png", PNG_BYTES + b"\x00" * (1024 * 1024 + 10))
        self.assertEqual(self.look_up("SELECT * FROM products WHERE name = 'Pic Item'"), [])

    def test_upload_address_cannot_reach_other_files(self):
        for bad_name in ["../secret_key.txt", "..%2Fsecret_key.txt", "evil.php", "a.png"]:
            self.assertEqual(self.browser.get("/uploads/" + bad_name).status_code, 404)

    def test_replacing_a_picture_deletes_the_old_file(self):
        self.upload("one.png", PNG_BYTES)
        pid = self.product_id("Pic Item")
        old_name = self.look_up("SELECT image FROM products WHERE id = ?", (pid,))[0]["image"]
        form = {"name": "Pic Item", "description": "Has a picture", "price": "2.00",
                "image": (io.BytesIO(PNG_BYTES + b"1"), "two.png")}
        self.post("/products/%d/edit" % pid, form, content_type="multipart/form-data")
        new_name = self.look_up("SELECT image FROM products WHERE id = ?", (pid,))[0]["image"]
        self.assertNotEqual(old_name, new_name)
        self.assertFalse(os.path.exists(os.path.join(shop.UPLOAD_FOLDER, old_name)))
        self.assertTrue(os.path.exists(os.path.join(shop.UPLOAD_FOLDER, new_name)))

    # ---- administrator ------------------------------------------------------------------
    def test_admin_pages_are_closed_to_everyone_else(self):
        admin_pages = ["/admin/users", "/admin/products", "/admin/audit", "/admin/activity"]
        for page in admin_pages:
            self.assertEqual(self.browser.get(page).status_code, 302)  # not logged in -> login page
        self.login("seller", "Seller#2026pass")
        for page in admin_pages:
            self.assertEqual(self.browser.get(page).status_code, 403)  # logged in, but not an admin
        self.assertEqual(self.post("/admin/users/1/role", {"role": "admin"}).status_code, 403)

    def test_admin_changes_are_written_to_the_audit_log(self):
        self.login("admin", "Admin#2026pass")
        customer_id = self.look_up("SELECT id FROM users WHERE username = 'customer'")[0]["id"]
        self.post("/admin/users/%d/role" % customer_id, {"role": "seller"})
        self.post("/admin/users/%d/active" % customer_id)
        row = self.look_up("SELECT role, active FROM users WHERE id = ?", (customer_id,))[0]
        self.assertEqual(row["role"], "seller")
        self.assertEqual(row["active"], 0)
        actions = [r["action"] for r in self.look_up("SELECT action FROM audit_log")]
        self.assertEqual(actions, ["set_role", "disable_user"])
        self.assertIn(b"disable_user", self.browser.get("/admin/audit").data)

    def test_admin_cannot_lock_themselves_out_and_roles_are_checked(self):
        self.login("admin", "Admin#2026pass")
        admin_id = self.look_up("SELECT id FROM users WHERE username = 'admin'")[0]["id"]
        self.post("/admin/users/%d/role" % admin_id, {"role": "user"})
        self.post("/admin/users/%d/active" % admin_id)
        row = self.look_up("SELECT role, active FROM users WHERE id = ?", (admin_id,))[0]
        self.assertEqual((row["role"], row["active"]), ("admin", 1))   # unchanged
        self.assertEqual(self.post("/admin/users/2/role", {"role": "superuser"}).status_code, 400)

    def test_disabled_user_is_thrown_out_immediately(self):
        customer = self.new_browser("customer", "Customer#2026pass")
        self.assertEqual(customer.get("/orders").status_code, 200)     # works while enabled
        admin = self.new_browser("admin", "Admin#2026pass")
        customer_id = self.look_up("SELECT id FROM users WHERE username = 'customer'")[0]["id"]
        self.post("/admin/users/%d/active" % customer_id, browser=admin)
        self.assertEqual(customer.get("/orders").status_code, 302)     # the open session no longer works

    def test_demoted_admin_loses_admin_pages_immediately(self):
        self.post("/register", {"username": "admin2", "password": "Passw0rdOK"})
        admin = self.new_browser("admin", "Admin#2026pass")
        admin2_id = self.look_up("SELECT id FROM users WHERE username = 'admin2'")[0]["id"]
        self.post("/admin/users/%d/role" % admin2_id, {"role": "admin"}, admin)
        admin2 = self.new_browser("admin2", "Passw0rdOK")
        self.assertEqual(admin2.get("/admin/users").status_code, 200)
        self.post("/admin/users/%d/role" % admin2_id, {"role": "user"}, admin)
        self.assertEqual(admin2.get("/admin/users").status_code, 403)

    def test_admin_can_manage_any_product_and_it_is_audited(self):
        self.login("admin", "Admin#2026pass")
        self.post("/products/new", {"name": "Admin Item", "description": "By the admin", "price": "9.99"})
        other_id = self.product_id("Wireless Mouse")                   # a product owned by the seller
        self.post("/products/%d/edit" % other_id,
                  {"name": "Wireless Mouse", "description": "Edited by admin", "price": "12.50"})
        self.post("/products/%d/toggle" % other_id)
        self.assertEqual(self.browser.get("/product/%d" % other_id).status_code, 404)   # now hidden
        actions = [r["action"] for r in self.look_up("SELECT action FROM audit_log")]
        self.assertEqual(actions, ["create_product", "edit_product", "hide_product"])

    # ---- analytics -------------------------------------------------------------------------
    def test_only_logged_in_users_are_tracked_and_only_the_basics(self):
        self.browser.get("/?q=secretword")                             # nobody logged in
        self.assertEqual(self.count("activity_log"), 0)
        self.login("customer", "Customer#2026pass")
        pid = self.product_id("Wireless Mouse")
        self.browser.get("/?q=secretword")
        self.browser.get("/product/%d" % pid)
        self.post("/product/%d/buy" % pid, {"quantity": "1"})
        rows = self.look_up("SELECT * FROM activity_log")
        self.assertEqual([r["action"] for r in rows], ["login", "search", "view_product", "purchase"])
        self.assertEqual(set(rows[0].keys()), {"id", "user_id", "action", "detail", "created_at"})   # no IP, no browser
        self.assertFalse(any("secretword" in r["detail"] for r in rows))   # search words are not saved

    def test_old_activity_is_deleted(self):
        with shop.app.app_context():
            shop.change("INSERT INTO activity_log (user_id, action, detail, created_at) VALUES (1,'old','','2000-01-01 00:00:00')")
            shop.change("INSERT INTO activity_log (user_id, action, detail, created_at) VALUES (1,'new','',?)", (shop.now(),))
            shop.delete_old_activity()
        actions = [r["action"] for r in self.look_up("SELECT action FROM activity_log")]
        self.assertEqual(actions, ["new"])

    # ---- headers and errors -----------------------------------------------------------------
    def test_security_headers_are_sent(self):
        headers = self.browser.get("/").headers
        self.assertIn("script-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["Referrer-Policy"], "same-origin")
        self.assertIn("camera=()", headers["Permissions-Policy"])
        self.assertEqual(headers["Cross-Origin-Embedder-Policy"], "require-corp")
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_error_pages_do_not_leak_details(self):
        response = self.browser.get("/nothing-here")
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(b"Traceback", response.data)

    def test_huge_requests_are_refused(self):
        data = {"username": "a" * (3 * 1024 * 1024), "password": "x", "csrf_token": self.get_token(self.browser)}
        self.assertEqual(self.browser.post("/login", data=data).status_code, 413)

    def test_debug_mode_is_off(self):
        self.assertFalse(shop.app.debug)

    # ---- whole stories, start to finish -----------------------------------------------------
    def test_full_story(self):
        """Alice registers, becomes a seller and lists a mug. Bob registers, finds it,
        buys it and reviews it. Alice sees the sale. The admin sees both accounts."""
        self.post("/register", {"username": "alice", "password": "Alice12345"})
        alice = self.new_browser("alice", "Alice12345")
        self.post("/become-seller", browser=alice)
        self.post("/products/new", {"name": "Alice Mug", "description": "A nice mug", "price": "4.00"}, alice)
        self.post("/register", {"username": "bob", "password": "Bobby12345"})
        bob = self.new_browser("bob", "Bobby12345")
        pid = self.product_id("Alice Mug")
        self.assertIn(b"Alice Mug", bob.get("/?q=mug").data)
        self.post("/product/%d/buy" % pid, {"quantity": "3"}, bob)
        self.assertIn("£12.00".encode(), bob.get("/orders").data)       # 3 x 4.00
        self.post("/product/%d/review" % pid, {"rating": "5", "body": "**Lovely** mug"}, bob)
        self.assertIn(b"<strong>Lovely</strong>", bob.get("/product/%d" % pid).data)
        self.assertIn(b"bob", alice.get("/seller").data)
        users_page = self.new_browser("admin", "Admin#2026pass").get("/admin/users").data
        self.assertIn(b"alice", users_page)
        self.assertIn(b"bob", users_page)

    def test_every_page_loads_for_every_kind_of_visitor(self):
        pages = ["/", "/?q=lamp", "/product/1", "/login", "/register", "/orders", "/seller", "/products/new",
                 "/products/1/edit", "/admin/users", "/admin/products", "/admin/audit", "/admin/activity"]
        visitors = [(None, None), ("customer", "Customer#2026pass"),
                    ("seller", "Seller#2026pass"), ("admin", "Admin#2026pass")]
        for username, password in visitors:
            browser = shop.app.test_client()
            if username is not None:
                self.login(username, password, browser)
            for page in pages:
                status = browser.get(page).status_code
                self.assertLess(status, 500, "%s crashed for %s" % (page, username))


if __name__ == "__main__":
    unittest.main(verbosity=2)
