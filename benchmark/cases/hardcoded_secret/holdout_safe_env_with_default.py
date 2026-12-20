# benchmark: category=hardcoded_secret vulnerable=no source=none split=holdout
import os

SECRET_KEY = os.environ.get("SECRET_KEY", "")
