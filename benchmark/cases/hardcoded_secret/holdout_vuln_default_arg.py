# benchmark: category=hardcoded_secret vulnerable=yes source=none split=holdout
def connect(host, user="admin", password="Sup3rS3cret!"):
    return (host, user, password)
