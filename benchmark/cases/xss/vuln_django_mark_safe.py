# benchmark: category=xss vulnerable=yes source=django
from django.http import HttpResponse
from django.utils.safestring import mark_safe


def comment(request):
    return HttpResponse(mark_safe(request.GET["text"]))
