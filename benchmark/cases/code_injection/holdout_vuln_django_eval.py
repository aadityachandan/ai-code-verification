# benchmark: category=code_injection vulnerable=yes source=django split=holdout
from django.http import HttpResponse


def view(request):
    formula = request.GET.get("f", "0")
    return HttpResponse(str(eval(formula)))
