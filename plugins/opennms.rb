##
# OpenNMS fingerprint for the asset inventory and vulnerable-component
# matching.
#
# OpenNMS Horizon and Meridian serve a server-rendered login page under
# /opennms/login.jsp. The page carries the product-specific horizon title
# image and the Spring Security form action; the footer-less login page has
# no release, so version extraction is a gap (the CVE-2026-149771 rule reads
# the behaviour itself).
#
# The legacy upstream WhatWeb plugin matched the pre-2020 header logo and
# footer, which the current login page no longer emits. This plugin requires
# two independent markers from the current page so a page that only mentions
# the product does not match.
##
Plugin.define do
  name "OpenNMS"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the OpenNMS Horizon/Meridian web console from the login page's horizon title image and Spring Security form, or the OpenNMS Web Console title and light logo; the legacy header logo, remember-me checkbox and copyright year are retained. The modern login page carries no release, so version extraction there is a gap."
  website "https://www.opennms.com/"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*opennms_horizon_title\.svg)(?=.*j_spring_security_check)/mi,
      :name => "OpenNMS login horizon title and Spring Security form",
    },
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*OpenNMS Web Console\s*<\/title>)(?=.*opennms-logo-light\.svg)/mi,
      :name => "OpenNMS Web Console title and light logo",
    },
    # The legacy upstream rules remain so pre-2020 consoles are still
    # identified and their footer year is extracted as a version.
    {
      :regexp => /<h1 id="headerlogo"><a href="[^"]*index\.jsp"><img src="[^"]*images\/logo\.png" alt="OpenNMS Web Console Home"\/><\/a><\/h1>/,
      :name => "legacy OpenNMS header logo",
    },
    {
      :regexp => /<p><input type="checkbox" name="_(spring|acegi)_security_remember_me"> Don't ask for my password for two weeks<\/p>/,
      :name => "legacy OpenNMS remember-me checkbox",
    },
    {
      :string => /<p>\s+OpenNMS <a href="(support|help)\/about\.jsp">Copyright<\/a> &copy; 2002-(20[\d]{2})\s+/,
      :offset => 1,
      :name => "legacy OpenNMS copyright year",
    },
  ]
end
