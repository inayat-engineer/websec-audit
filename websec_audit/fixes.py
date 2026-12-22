"""Copy-paste fixes per platform. A finding is only useful to a site owner
if it says exactly what to change on the stack they actually run."""

from __future__ import annotations


def header_fix(name: str, value: str) -> dict[str, str]:
    return {
        "Nginx": f'add_header {name} "{value}" always;',
        "Apache (.htaccess)": f'Header always set {name} "{value}"',
        "Vercel (vercel.json)": (
            '{\n  "headers": [{\n    "source": "/(.*)",\n    "headers": [\n'
            f'      {{ "key": "{name}", "value": "{value}" }}\n    ]\n  }}]\n}}'
        ),
        "Express (Node.js)": (
            "// npm i helmet  (sets this and other headers)\n"
            "app.use(require('helmet')());\n"
            f"// or by hand:\napp.use((req, res, next) => {{ res.set('{name}', '{value}'); next(); }});"
        ),
        "Cloudflare": "Rules → Transform Rules → Modify Response Header → Set static: "
                      f"{name} = {value}",
    }


def remove_header_fix(name: str) -> dict[str, str]:
    fixes = {
        "Nginx": "server_tokens off;   # hides the version in the Server header"
                 if name.lower() == "server" else f"proxy_hide_header {name};\nfastcgi_hide_header {name};",
        "Apache (.htaccess)": "ServerTokens Prod\nServerSignature Off   # in httpd.conf"
                              if name.lower() == "server" else f"Header always unset {name}",
    }
    if name.lower() == "x-powered-by":
        fixes["PHP (php.ini)"] = "expose_php = Off"
        fixes["Express (Node.js)"] = "app.disable('x-powered-by');"
    return fixes


HTTPS_REDIRECT = {
    "Nginx": "server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n}",
    "Apache (.htaccess)": "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
    "WordPress": "Settings → General: set both URLs to https://, then add the Apache rule above "
                 "or enable 'Always Use HTTPS' in Cloudflare.",
    "Cloudflare": "SSL/TLS → Edge Certificates → Always Use HTTPS: On",
}

BLOCK_SENSITIVE_FILES = {
    "Nginx": "location ~ /\\.(?!well-known) { deny all; }\n"
             "location ~* \\.(sql|bak|old|zip|tar|gz|swp)$ { deny all; }",
    "Apache (.htaccess)": '<FilesMatch "^\\.">\n    Require all denied\n</FilesMatch>\n'
                          '<FilesMatch "\\.(sql|bak|old|zip|tar|gz|swp)$">\n    Require all denied\n</FilesMatch>',
    "Deployment": "Do not deploy the repository folder itself. Build into a clean folder "
                  "(dist/, public/) and upload only that.",
}

DIRECTORY_LISTING = {
    "Nginx": "autoindex off;",
    "Apache (.htaccess)": "Options -Indexes",
}

COOKIE_FLAGS = {
    "PHP (php.ini)": "session.cookie_secure = 1\nsession.cookie_httponly = 1\nsession.cookie_samesite = Lax",
    "Express (Node.js)": "res.cookie('session', value, { secure: true, httpOnly: true, sameSite: 'lax' });",
    "Django (settings.py)": "SESSION_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\nCSRF_COOKIE_SECURE = True",
    "Laravel (config/session.php)": "'secure' => true,\n'http_only' => true,\n'same_site' => 'lax',",
}

CORS = {
    "Express (Node.js)": "app.use(require('cors')({ origin: ['https://app.example.com'], credentials: true }));",
    "Nginx": "# Allow a fixed list, never echo $http_origin blindly\n"
             "if ($http_origin = 'https://app.example.com') {\n"
             "    add_header Access-Control-Allow-Origin $http_origin always;\n}",
}

WORDPRESS_XMLRPC = {
    "Apache (.htaccess)": "<Files xmlrpc.php>\n    Require all denied\n</Files>",
    "Nginx": "location = /xmlrpc.php { deny all; }",
    "WordPress": "Or install a plugin such as 'Disable XML-RPC' if no app (Jetpack, mobile app) needs it.",
}

WORDPRESS_USERS = {
    "WordPress (functions.php)": (
        "add_filter('rest_endpoints', function ($e) {\n"
        "    if (!is_user_logged_in()) {\n"
        "        unset($e['/wp/v2/users'], $e['/wp/v2/users/(?P<id>[\\d]+)']);\n"
        "    }\n    return $e;\n});"
    ),
}
