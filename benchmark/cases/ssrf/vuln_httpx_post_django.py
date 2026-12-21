# benchmark: category=ssrf vulnerable=yes source=django
import httpx


def webhook(request):
    hook = request.POST.get("callback")
    httpx.post(hook, json={"ok": True})
