# Behavioral check for the Gopeed plugin's product markers.
#
# Usage: ruby plugin_gopeed_check.rb <plugins directory>
# Exits 1 if a genuine Gopeed landing does not match, or a lookalike does.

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
  <html>
  <head>
    <meta charset="UTF-8">
    <meta name="description" content="A modern download manager.">
    <meta name="apple-mobile-web-app-title" content="Gopeed">
    <link rel="manifest" href="manifest.json">
    <title>Gopeed</title>
  </head>
  <body><script src="flutter_bootstrap.js" async></script></body>
  </html>
HTML

TITLE_ONLY = "<!DOCTYPE html><html><head><title>Gopeed</title></head><body>Gopeed.</body></html>"
DESCRIPTION_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Downloader</title>
  <meta name="description" content="A modern download manager.">
  </head><body><script src="flutter_bootstrap.js"></script></body></html>
HTML
FLUTTER_LOOKALIKE = <<~HTML
  <!DOCTYPE html><html><head><title>Other Flutter app</title>
  <meta name="description" content="A modern download manager.">
  <link rel="manifest" href="manifest.json">
  </head><body><script src="flutter_bootstrap.js"></script></body></html>
HTML
TITLE_VARIANT = <<~HTML
  <!DOCTYPE html><html><head><title>Gopeed Downloader</title>
  <meta name="description" content="A modern download manager.">
  <link rel="manifest" href="manifest.json">
  </head><body><script src="flutter_bootstrap.js"></script></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_gopeed_check.rb <plugins directory>"
load File.join(plugins_directory, "gopeed.rb")

plugin = Plugin.plugins.fetch(0)
body_match = plugin.matches.find { |match| match[:search] == "body" }
abort "expected a body match" if body_match.nil?

body_regexp = Regexp.new(body_match[:regexp])

cases = {
  "real Gopeed landing" => [LANDING, true],
  "title-only page" => [TITLE_ONLY, false],
  "description and loader without the exact title" => [DESCRIPTION_ONLY, false],
  "other Flutter app with the same description" => [FLUTTER_LOOKALIKE, false],
  "title variant" => [TITLE_VARIANT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(body_regexp).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_gopeed_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
