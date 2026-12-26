Plugin.define do
  name "Adminer"
  authors [
    "Ostorlab",
  ]
  version "0.2"
  description "Adminer is a full-featured database management tool (single PHP file). Fingerprints the login page, driver selector, footer branding and version, and rejects pages that only mention Adminer."
  website "https://www.adminer.org/"

  matches [
    {
      :search => "body",
      :regexp => /<title>Login - (?:[^<]* - )?Adminer<\/title>/i,
      :name => "Adminer Login Page Title"
    },
    {
      :search => "body",
      :regexp => /<select name=['"]auth\[driver\]['"][^>]*>.*?value=['"]pgsql['"]/im,
      :name => "Adminer Driver Selector"
    },
    {
      :search => "body",
      :regexp => /<h1><a href='https:\/\/www\.adminer\.org\/'[^>]*>.*?Adminer<\/a> <span class='version'>/i,
      :name => "Adminer Footer Branding with Version"
    },
    {
      :search => "body",
      :version => /<span class='version'>\s*([0-9.]+)/i,
      :name => "Adminer Version (Footer)"
    },
    {
      :search => "body",
      :version => /verifyVersion,\s*['"]([0-9.]+)['"]/i,
      :name => "Adminer Version (JavaScript)"
    },
    {
      :search => "body",
      :version => /(?:adminer\.php)?\?file=default\.css&amp;version=([0-9.]+)/i,
      :name => "Adminer Version (CSS)"
    },
  ]
end
