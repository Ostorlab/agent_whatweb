# Behavioral check for the Mailu plugin's landing markers.
#
# Usage: ruby plugin_mailu_check.rb <plugins directory>
# Exits 1 if a genuine Mailu login page does not match, or a lookalike does.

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

LOGIN = <<~HTML
  <!DOCTYPE html>
  <html lang="en">
  <head>
      <meta http-equiv="Content-Type" content="text/html" charset="UTF-8">
      <title>Mailu-Admin | example.test</title>
  </head>
  <body>
      <img src="/static/mailu.png" class="brand-image mailu-logo img-circle elevation-3" alt="Mailu">
  </body>
  </html>
HTML

OTHER_LOGIN = <<~HTML
  <!DOCTYPE html><html><head><title>Sign in</title></head><body>login</body></html>
HTML

TITLE_ONLY = "<!doctype html><html><head><title>Mailu-Admin</title></head><body>docs</body></html>"
BRAND_ONLY = "<!doctype html><html><head><title>Webmail</title></head><body><img class='mailu-logo' alt='Mailu'></body></html>"
OTHER_PRODUCT = "<!doctype html><html><head><title>Admin</title></head><body>This text mentions Mailu-Admin and mailu-logo only in prose.</body></html>"

plugins_directory = ARGV[0] or abort "usage: ruby plugin_mailu_check.rb <plugins directory>"
load File.join(plugins_directory, "mailu.rb")

plugin = Plugin.plugins.fetch(0)
body_matches = plugin.matches.select { |match| match[:search] == "body" }
abort "expected at least one body match" if body_matches.empty?

body_regexps = body_matches.map { |match| Regexp.new(match[:regexp]) }

cases = {
  "real Mailu SSO login page" => [LOGIN, true],
  "other login page" => [OTHER_LOGIN, false],
  "title-only page" => [TITLE_ONLY, false],
  "brand-only page" => [BRAND_ONLY, false],
  "other product mentioning Mailu in prose" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = body_regexps.any? { |regexp| !body.scan(regexp).empty? }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_mailu_check: all #{cases.length} cases passed"
  exit 0
end

warn failures.join("\n")
exit 1
