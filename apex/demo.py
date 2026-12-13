from .models import TargetContext
def demo_context():
    # Planted, obviously-fake demo target. Secret-shaped values assembled from fragments.
    fake_aws="AKIA"+"FAKEFAKEFAKEFAKE"[:16]
    fake_stripe="sk_"+"live_"+"FAKEFAKEFAKEFAKEFAKE"
    body=f'''<html><head><title>DemoBank</title><script src="/app.js"></script></head><body>
    <form action="/account/email" method="post"><input name="email"></form>
    <form action="/transfer" method="post"><input name="amount"><input name="to"></form>
    <a href="/login?next=https://evil.example">login</a><img src="http://cdn.example/x.png">
    <script src="https://cdn.example/lib.js"></script>
    <script>const k="{fake_aws}";</script></body></html>'''
    return TargetContext(url="https://demo.apex.local/",status=200,
      headers={"Server":"nginx/1.18","Access-Control-Allow-Origin":"*","Access-Control-Allow-Credentials":"true"},
      body=body,cookies=["session=demo123; Path=/"],
      forms=[{"action":"/account/email","method":"post","fields":["email"]},
             {"action":"/transfer","method":"post","fields":["amount","to"]},
             {"action":"/account/delete","method":"get","fields":[]}],
      links=["https://demo.apex.local/login?next=https://evil.example"],
      scripts=["https://demo.apex.local/app.js"],
      js_bodies={"https://demo.apex.local/app.js":f'const s="{fake_stripe}"; fetch("/api/internal/users"); fetch("/api/v1/accounts"); const g="/graphql";'},
      pages=[{"url":"https://demo.apex.local/","status":200,"depth":0}],
      endpoints=[{"path":"/api/internal/users","kind":"admin/internal","source":"https://demo.apex.local/app.js"},
                 {"path":"/api/v1/accounts","kind":"api","source":"https://demo.apex.local/app.js"},
                 {"path":"/graphql","kind":"graphql","source":"https://demo.apex.local/app.js"}],
      tech_details=[{"name":"nginx","confidence":"high","evidence":"response header/cookie"},
                    {"name":"React","confidence":"medium","evidence":"page content marker"}],
      crawl={"depth":1,"max_pages":20,"visited":1,"sitemap_urls":0},
      exposed={"/.env":200,"/.git/config":200,"/backup.zip":404,"/phpinfo.php":200},
      tls={"version":"TLSv1.2","days_left":12},tech=["nginx","React"],
      security_txt={"found":False,"status":404,"body":""},
      robots={"found":True,"status":200,"body":"User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /tmp/\n"})
