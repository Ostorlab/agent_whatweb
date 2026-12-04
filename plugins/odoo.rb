Plugin.define do
  name "Odoo"
  authors [
    "Naglis Jonaitis",
    "Andrew Horton",
    "Ostorlab",
  ]
  version "0.3"
  description "Identifies Odoo, the open-source ERP and CRM suite, from the unauthenticated database-manager page, the login form and the session bootstrap marker. The landing exposes no release; the installed version is not rendered on the public pages, so version extraction is a gap recorded against the CVE rule."
  website "https://www.odoo.com/"

  matches [
    {
      :search => "body",
      :regexp => /class=["'][^"']*o_database_list/i,
      :name => "Odoo database manager",
    },
    {
      :search => "body",
      :regexp => /oe_login_form/i,
      :name => "Odoo login form",
    },
    {
      :search => "body",
      :regexp => /odoo\.__session_info__/i,
      :name => "Odoo session bootstrap",
    },
    {
      :search => "body",
      :regexp => /<meta name="generator" content="Odoo"/i,
      :name => "Odoo generator",
    },
    {
      :url => "/web/static/img/favicon.ico",
      :md5 => "54b4bf8bd6951c19ae77e286589b0e85",
    },
    {
      :url => "/web/static/src/img/favicon.ico",
      :md5 => "a342fe863a8e41dff2a55410c7f118c5",
    },
  ]
end
