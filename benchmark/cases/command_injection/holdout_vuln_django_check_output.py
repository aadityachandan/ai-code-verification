# benchmark: category=command_injection vulnerable=yes source=django split=holdout
import subprocess


def ping(request):
    host = request.GET["host"]
    out = subprocess.check_output("ping -c 1 %s" % host, shell=True)
    return out
