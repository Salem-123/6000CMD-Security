# Mac: sets everything up and starts the shop.
# Run:   bash start.sh
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is needed. Install it from https://www.python.org/downloads/ and try again."
  exit 1
fi
python3 -m venv .venv || { echo "Could not create the virtual environment."; exit 1; }
source .venv/bin/activate
pip install -q --disable-pip-version-check -r requirements.txt || { echo "Could not install Flask (check your internet connection)."; exit 1; }
python app.py
