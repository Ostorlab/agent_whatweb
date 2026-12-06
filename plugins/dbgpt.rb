##
# DB-GPT fingerprint for the asset inventory and vulnerable-component matching.
#
# DB-GPT (eosphoros-ai/DB-GPT) serves its Next.js web console from the
# application root. The exported landing document carries the product's exact
# description meta tag ("Revolutionizing Database Interactions with Private
# LLM Technology") and the DB-GPT branding: og:title "DB-GPT", the
# `alt="DB-GPT"` logo and the shipped `/LOGO_1.png` asset. Those markers do not
# appear together on a generic Next.js console.
#
# The landing does not name an application release, so the plugin does not
# extract a version. The companion CVE-2026-144916 rule reads the public
# connector API behaviour itself.
##
Plugin.define do
  name "DB-GPT"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies eosphoros-ai DB-GPT, the open-source AI data application, from its exported Next.js web console landing: the exact product description meta tag and the DB-GPT og:title, logo and LOGO_1.png branding. The landing carries no application release, so version extraction is a gap."
  website "https://github.com/eosphoros-ai/DB-GPT"

  matches [
    {
      :search => "body",
      :regexp => /<meta(?=[^>]*name=["']description["'])[^>]*content=["']Revolutionizing Database Interactions with Private LLM Technology["']/i,
      :name => "DB-GPT description meta",
    },
    {
      :search => "body",
      :regexp => /\A(?=.*<meta(?=[^>]*name=["']description["'])[^>]*content=["']Revolutionizing Database Interactions with Private LLM Technology["'])(?=.*<meta(?=[^>]*property=["']og:title["'])[^>]*content=["']DB-GPT["'])(?=.*alt=["']DB-GPT["'])(?=.*LOGO_1\.png)/mi,
      :name => "DB-GPT og:title and landing branding",
    },
  ]
end
