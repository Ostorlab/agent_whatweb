# Behavioral check for the GLPI plugin's product markers.
#
# Usage: ruby plugin_glpi_check.rb <plugins directory>
# Exits 1 if a genuine GLPI landing does not match, or a lookalike does.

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

LANDING = <<~HTML
  <!DOCTYPE html>
  <html lang="en" data-glpi-theme="auror">
  <head>
    <title>Authentication - GLPI</title>
    <meta property="glpi:csrf_token" content="0123456789abcdef">
  </head>
  <body><form action="/front/login.php"></form></body>
  </html>
HTML

TITLE_ONLY = "<!DOCTYPE html><html><head><title>Authentication - GLPI</title></head><body>GLPI.</body></html>"
META_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Authentication</title>
  <meta property="glpi:csrf_token" content="0123456789abcdef">
  </head><body></body></html>
HTML
OTHER_PRODUCT = <<~HTML
  <!DOCTYPE html><html><head><title>Authentication - Other</title>
  <meta property="other:csrf_token" content="0123456789abcdef">
  </head><body></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_glpi_check.rb <plugins directory>"
load File.join(plugins_directory, "glpi.rb")

plugin = Plugin.plugins.fetch(0)
body_match = plugin.matches.find { |match| match[:search] == "body" }
abort "expected a body match" if body_match.nil?

body_regexp = Regexp.new(body_match[:regexp])

cases = {
  "real GLPI landing" => [LANDING, true],
  "title-only page" => [TITLE_ONLY, false],
  "csrf meta without the exact title" => [META_ONLY, false],
  "other product" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(body_regexp).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_glpi_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
