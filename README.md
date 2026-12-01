
6000CMD Security coursework. A small web shop built with **Python + Flask + SQLite**.
It uses local test data only: no real payments, no real personal data.

## 1. What you need

* **Python 3.9 or newer.** Check by opening a terminal and typing:
  * Mac: `python3 --version`
  * Windows: `py --version`
  * If it is missing, install it from https://www.python.org/downloads/
    (on Windows, tick **"Add python.exe to PATH"** during the install).
* An internet connection the first time (to download Flask). Nothing else is needed.

## 2. Run it

### Mac (MacBook)

1. Unzip the project (or clone it) and open **Terminal**.
2. Go into the project folder, for example:
   ```
   cd ~/Downloads/ABC_Shop
   ```
3. Start it:
   ```
   bash start.sh
   ```
4. Wait until the terminal says **"Open this address in your browser: http://127.0.0.1:8000"**,
   then open that address in Safari or Chrome.
5. To stop the shop, click the terminal and press **CTRL+C**.

### Windows

1. Unzip the project.
2. Double-click **`start.bat`**. A black window opens and sets everything up.
3. When it says **"Open this address in your browser: http://127.0.0.1:8000"**, open that address in a browser.
4. To stop the shop, close the black window (or press CTRL+C in it).

### Manual way (if the start file does not work)

Mac:
```
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Windows (Command Prompt):
```
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:8000**.
(Inside the activated `.venv`, the word `python` works on every system.)

### If something goes wrong

| Problem | Fix |
|---|---|
| `Address already in use` | Another program uses port 8000. Use another port. Mac: `PORT=8001 python app.py`  Windows: `set PORT=8001` then `python app.py`. Open `http://127.0.0.1:8001` instead. |
| `command not found: python` (Mac) | Use `python3`, or activate the environment first (`source .venv/bin/activate`). |
| `permission denied: ./start.sh` | Run it as `bash start.sh` instead. |
| `pip` cannot download Flask | Check the internet connection and run the start file again. |
| Want a fresh start | Stop the shop, delete the **`instance`** folder, start again. |
| Page says "Bad request" after leaving it open for a long time | The security token in the form expired. Go back, refresh the page and try again. |

## 3. Test accounts (fake, local only)

| Username   | Password            | Role                      |
|------------|---------------------|---------------------------|
| `admin`    | `Admin#2026pass`    | Administrator             |
| `seller`   | `Seller#2026pass`   | Seller (owns the 6 demo products) |
| `customer` | `Customer#2026pass` | Normal user               |

You can also click **Register** to make your own account. A normal user can become a
seller from **My orders -> Upgrade my account to a seller account**.

## 8. Run the automated tests

Inside the activated environment (see "Manual way"):
```
python test_app.py
```
It takes about 25 seconds, uses a temporary database and
ends with `OK`.