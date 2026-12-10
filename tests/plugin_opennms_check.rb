# Behavioral check for the OpenNMS plugin's login-page markers.
#
# Usage: ruby plugin_opennms_check.rb <plugins directory>
# Exits 1 if a genuine OpenNMS login page does not match, or a lookalike does.

class Plugin
  @plugins = []
  ALLOWED = %i[name authors version description website dorks matches passive aggressive].freeze

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  ALLOWED.each do |attribute|
    define_method(attribute) do |value = nil|
      instance_variable_set("@#{attribute}", value) unless value.nil?
      instance_variable_get("@#{attribute}")
    end
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(name, *_args, &_block)
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}"
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end

# The current 37.0.0 login.jsp markers: the horizon title image, the Spring
# Security form action and the light logo. The page is footer-less, so it
# carries no release.
VULNERABLE = <<~HTML
  <!doctype html>
  <html>
  <head><title>OpenNMS Web Console</title></head>
  <body>
    <div class="login-page">
      <div class="card login-form rounded">
        <img src="images/opennms_horizon_title.svg" class="horizon" width="185px" />
        <form id="loginForm" name="loginForm" method="post" action="j_spring_security_check">
          <input id="input_j_username" name="j_username" placeholder="Username" />
          <input id="input_j_password" name="j_password" type="password" />
        </form>
      </div>
      <img src="images/opennms-logo-light.svg" width="180px" />
    </div>
  </body>
  </html>
HTML

# The fixed release ships the same login page: the CVE-2026-149771 rule reads
# the anonymous Jolokia behaviour, not the page, so the fingerprint must match
# both the vulnerable and fixed landings. Keep the fixture equal on purpose.
FIXED = VULNERABLE

TITLE_ONLY = "<!doctype html><html><head><title>OpenNMS Web Console</title></head><body>OpenNMS docs.</body></html>"
HORIZON_ONLY = "<!doctype html><html><head><title>Status</title></head><body><img src=\"images/opennms_horizon_title.svg\" /></body></html>"
FORM_ONLY = "<!doctype html><html><head><title>Login</title></head><body><form action=\"j_spring_security_check\"></form></body></html>"
OTHER_PRODUCT = "<!doctype html><html><head><title>Other console</title></head><body>OpenNMS is mentioned in prose only.</body></html>"
LEGACY = <<~HTML
  <!doctype html>
  <html><head><title>OpenNMS Web Console</title></head>
  <body>
    <h1 id="headerlogo"><a href="index.jsp"><img src="images/logo.png" alt="OpenNMS Web Console Home"/></a></h1>
    <p><input type="checkbox" name="_spring_security_remember_me"> Don't ask for my password for two weeks</p>
    <p>
      OpenNMS <a href="support/about.jsp">Copyright</a> &copy; 2002-2012
    </p>
  </body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_opennms_check.rb <plugins directory>"
load File.join(plugins_directory, "opennms.rb")

plugin = Plugin.plugins.fetch(0)
body_matches = plugin.matches.select { |match| match[:search] == "body" }
abort "expected at least one body match" if body_matches.empty?

body_regexps = body_matches.map { |match| Regexp.new(match[:regexp]) }

cases = {
  "real OpenNMS 37.0.0 login page" => [VULNERABLE, true],
  "fixed OpenNMS login page" => [FIXED, true],
  "title-only page" => [TITLE_ONLY, false],
  "horizon image only" => [HORIZON_ONLY, false],
  "Spring form only" => [FORM_ONLY, false],
  "other product mentioning OpenNMS" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = body_regexps.any? { |regexp| !body.scan(regexp).empty? }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

legacy_matches = plugin.matches.reject { |match| match[:search] == "body" }
legacy_regexps = legacy_matches.filter_map { |match| Regexp.new(match[:regexp]) if match[:regexp] }
legacy_strings = legacy_matches.filter_map { |match| [Regexp.new(match[:string]), match[:offset]] if match[:string] }
failures << "legacy header/remember-me: expected a match" unless legacy_regexps.any? { |regexp| !LEGACY.scan(regexp).empty? }
failures << "legacy copyright year: expected 2012" unless legacy_strings.any? { |regexp, offset| LEGACY.scan(regexp).any? { |captures| captures[offset] == "2012" } }

if failures.empty?
  puts "plugin_opennms_check: all #{cases.length} cases and the legacy rules passed"
else
  warn failures.join("\n")
  exit 1
end
