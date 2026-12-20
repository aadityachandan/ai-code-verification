# benchmark: category=hardcoded_secret vulnerable=no source=none
import os

password = os.getenv("DB_PASSWORD")
