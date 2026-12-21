# benchmark: category=open_redirect vulnerable=yes source=django
from django.http import HttpResponseRedirect


def go(request):
    return HttpResponseRedirect(request.GET["to"])
