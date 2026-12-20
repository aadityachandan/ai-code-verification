# benchmark: category=hardcoded_secret vulnerable=yes source=none
import psycopg2

conn = psycopg2.connect(host="db", user="admin", password="P@ssw0rd123")
