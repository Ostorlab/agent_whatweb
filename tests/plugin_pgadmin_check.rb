# Behavioral check for the pgAdmin plugin's login-page markers.
#
# Usage: ruby plugin_pgadmin_check.rb <plugins directory>
# Exits 1 if a genuine pgAdmin login page does not match, or a lookalike does.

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

VULNERABLE = <<~HTML
  <!doctype html>
  <html lang="en"><head><title>pgAdmin 4</title>
  <link rel="shortcut icon" href="/favicon.ico?ver=91900" />
  <script src="/browser/pgadmin_commons.js?ver=91900"></script>
  </head><body><div id="pgadmin-login"></div></body></html>
HTML

FIXED = VULNERABLE.gsub("ver=91900", "ver=92000")

TITLE_ONLY = "<!doctype html><html><head><title>pgAdmin 4</title></head><body>pgAdmin documentation.</body></html>"
ASSET_ONLY = "<!doctype html><html><head><title>Console</title></head><body><script src=\"/browser/pgadmin_commons.js?ver=91900\"></script></body></html>"
OTHER_PRODUCT = "<!doctype html><html><head><title>Other console</title></head><body>This page mentions pgAdmin in prose only.</body></html>"
LOGIN_FORM = "<!doctype html><html><head><title>Login</title></head><body><form></form></body></html>"

plugins_directory = ARGV[0] or abort "usage: ruby plugin_pgadmin_check.rb <plugins directory>"
load File.join(plugins_directory, "pgadmin.rb")

plugin = Plugin.plugins.fetch(0)
body_matches = plugin.matches.select { |match| match[:search] == "body" }
abort "expected at least one body match" if body_matches.empty?

body_regexps = body_matches.map { |match| Regexp.new(match[:regexp]) }

cases = {
  "real pgAdmin 9.19 login page" => [VULNERABLE, true],
  "real pgAdmin 9.20 login page" => [FIXED, true],
  "title-only page" => [TITLE_ONLY, false],
  "asset-only page" => [ASSET_ONLY, false],
  "other product mentioning pgAdmin" => [OTHER_PRODUCT, false],
  "generic login form" => [LOGIN_FORM, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = body_regexps.any? { |regexp| !body.scan(regexp).empty? }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_pgadmin_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
