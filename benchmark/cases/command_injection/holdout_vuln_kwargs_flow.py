# benchmark: category=command_injection vulnerable=yes source=input split=holdout
import os


def backup(target="/tmp", *, extra=""):
    os.system("tar czf backup.tgz " + target + " " + extra)


backup(target=input())
