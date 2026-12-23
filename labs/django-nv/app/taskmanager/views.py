import html

from django.db import connection
from django.http import HttpResponse, HttpResponseRedirect
from django.views.decorators.csrf import csrf_exempt

from taskmanager.seed import USERS, ensure_seed


def _page(title: str, body: str) -> HttpResponse:
    return HttpResponse(
        "<!doctype html><html><head><meta charset='utf-8'><title>"
        + html.escape(title)
        + "</title></head><body><h1>"
        + html.escape(title)
        + "</h1>"
        + body
        + "</body></html>",
        content_type="text/html; charset=utf-8",
    )


def _user(request):
    return request.session.get("user") or ""


def health(_request):
    return HttpResponse('{"status":"ok"}', content_type="application/json")


def index(request):
    if _user(request):
        return HttpResponseRedirect("/taskManager/dashboard/")
    return HttpResponseRedirect("/taskManager/login/")


@csrf_exempt
def login(request):
    ensure_seed()
    if request.method == "POST":
        username = request.POST.get("username", "")
        password = request.POST.get("password", "")
        if USERS.get(username) == password:
            request.session["user"] = username
            return HttpResponseRedirect("/taskManager/dashboard/")
        return _page(
            "Django.nV Login",
            "<p>Invalid credentials for "
            + html.escape(username)
            + "</p><form method='post'><input name='username'><input name='password' type='password'>"
              "<button type='submit'>Login</button></form>",
        )
    return _page(
        "Django.nV Login",
        "<form method='post'><input name='username' placeholder='username'>"
        "<input name='password' type='password' placeholder='password'>"
        "<button type='submit'>Login</button></form>",
    )


def logout_view(request):
    request.session.flush()
    return HttpResponseRedirect(request.GET.get("redirect", "/taskManager/login/"))


def dashboard(request):
    if not _user(request):
        return HttpResponseRedirect("/taskManager/login/")
    ensure_seed()
    return _page(
        "Task Manager Dashboard",
        "<p>Welcome, " + html.escape(_user(request)) + "</p>"
        "<ul><li><a href='/taskManager/search/'>Search</a></li></ul>",
    )


@csrf_exempt
def search(request):
    if not _user(request):
        return HttpResponseRedirect("/taskManager/login/")
    ensure_seed()
    query = request.GET.get("q", "")
    # INTENTIONALLY VULNERABLE: raw SQL built from untrusted input.
    sql = "SELECT id, title, text FROM taskManager_project WHERE title LIKE '%" + query + "%' ORDER BY title"
    try:
        with connection.cursor() as cursor:
            cursor.execute(sql)
            rows = cursor.fetchall()
    except Exception as exc:  # noqa: BLE001 - database error is surfaced in the lab response
        return _page(
            "Search Projects",
            "<form method='get'><input name='q' value='" + html.escape(query, quote=True) + "'>"
            "<button type='submit'>Search</button></form><pre>SQL error: "
            + html.escape(str(exc))
            + "</pre>",
        )
    items = "".join(
        "<li>#" + html.escape(str(row[0])) + " " + html.escape(str(row[1])) + " - " + html.escape(str(row[2])) + "</li>"
        for row in rows
    )
    return _page(
        "Search Projects",
        "<form method='get'><input name='q' value='" + html.escape(query, quote=True) + "'>"
        "<button type='submit'>Search</button></form><ul>"
        + items
        + "</ul><p>SQL: <code>"
        + html.escape(sql)
        + "</code></p>",
    )
