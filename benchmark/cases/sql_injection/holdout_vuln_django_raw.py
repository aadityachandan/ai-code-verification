# benchmark: category=sql_injection vulnerable=yes source=django split=holdout
from myapp.models import User


def search(request):
    q = request.GET.get("q")
    return list(User.objects.raw(f"SELECT * FROM auth_user WHERE username LIKE '%{q}%'"))
