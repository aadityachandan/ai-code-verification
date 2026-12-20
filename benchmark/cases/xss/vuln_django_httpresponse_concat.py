# benchmark: category=xss vulnerable=yes source=django
from django.http import HttpResponse


def greet(request):
    name = request.GET.get("name")
    return HttpResponse("<b>Hi " + name + "</b>")
