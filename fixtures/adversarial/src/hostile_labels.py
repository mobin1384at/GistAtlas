def render_xss():
    msg = "</script><img src=x onerror='window.__xss_triggered=1'><svg onload='window.__xss_triggered=1'>"
    secret_inline = "sk-proj-1234567890abcdefghijklmnop"
    raise ValueError(msg)
