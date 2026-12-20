# benchmark: category=sql_injection vulnerable=no source=django split=holdout
from myapp.models import User


def search(request):
    q = request.GET.get("q")
    return list(User.objects.filter(username__icontains=q))
