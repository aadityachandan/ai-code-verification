# benchmark: category=deserialization vulnerable=yes source=django split=holdout
import base64
import pickle


def prefs(request):
    raw = request.COOKIES.get("prefs")
    return pickle.loads(base64.b64decode(raw))
