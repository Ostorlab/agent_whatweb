##
# Dolibarr ERP CRM fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Dolibarr serves its public login page from the document root with:
#
#   <title>Login @ 24.0.4</title>          (or "Login <custom> @ <release>")
#   Dolibarr.setContextVars({"DOL_VERSION":"24.0.4",...});
#   <input type="hidden" name="actionlogin" value="login">
#   <a href="https://www.dolibarr.org">...</a>
#
# The release is part of the login title (`@ <release>`) and of the
# DOL_VERSION runtime value; the plugin reports the authoritative DOL_VERSION.
# Requiring the title release, the Dolibarr runtime block with DOL_VERSION, the
# actionlogin input (with value="login" on the same control) and a Dolibarr
# product marker together keeps a page that merely mentions Dolibarr or repeats
# its title from matching. The companion CVE-2026-163740 detector is
# behavioural and does not depend on this version.
##
dolibarr_login = /\A(?=.*<title[^>]*>[^<]{0,160}@\s*\d+\.\d+(?:\.[0-9A-Za-z-]+)?\s*<\/title>)(?=.*Dolibarr\.setContextVars\s*\(\s*\{[^}]*"?DOL_VERSION"?\s*:\s*["'](\d+\.\d+(?:\.[0-9A-Za-z-]+)?)["'])(?=.*<input\b(?=[^<>]*\bname\s*=\s*["']actionlogin["'])(?=[^<>]*\bvalue\s*=\s*["']login["'])[^<>]*>)(?=.*(?:dolibarr\.org|dolibarr_logo|theme\/dolibarr))/mi

Plugin.define do
  name "Dolibarr ERP CRM"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Dolibarr ERP CRM from its public login page: the Login @ <release> title, the Dolibarr.setContextVars runtime block with DOL_VERSION, the actionlogin form and a Dolibarr product marker. The release is extracted from DOL_VERSION."
  website "https://www.dolibarr.org"

  matches [
    {
      :search => "body",
      :regexp => dolibarr_login,
      :version => dolibarr_login,
      :name => "Dolibarr ERP CRM login page",
    },
  ]
end
