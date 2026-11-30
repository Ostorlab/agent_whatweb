# Behavioral check for the Synaplan plugin's product markers.
#
# Usage: ruby plugin_synaplan_check.rb <plugins directory>
# Exits 1 if the real landing does not match either marker, or a lookalike
# matches.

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
  <!doctype html>
  <html lang="en" class="design-v2">
    <head>
      <meta charset="UTF-8" />
      <link rel="icon" type="image/svg+xml" href="/single_bird.svg" />
      <link rel="manifest" href="/site.webmanifest" />
      <meta name="apple-mobile-web-app-title" content="Synaplan" />
      <meta name="description" content="AI-powered knowledge management" />
      <title>Synaplan</title>
    </head>
    <body><div id="app"></div></body>
  </html>
HTML

APPLE_ONLY = <<~HTML
  <!doctype html><html><head>
    <meta name="apple-mobile-web-app-title" content="Synaplan" />
    <title>Synaplan</title>
  </head><body>hello</body></html>
HTML

MANIFEST_ONLY = <<~HTML
  <!doctype html><html><head>
    <link rel="manifest" href="/site.webmanifest" />
    <title>Synaplan</title>
  </head><body>hello</body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Synaplan</title></head>
  <body>Synaplan documentation and release notes.</body></html>
HTML

BACKEND_404 = <<~HTML
  <!doctype html><html><head><title>404 Not Found</title></head>
  <body>The requested resource was not found.</body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head>
    <link rel="manifest" href="/site.webmanifest" />
    <meta name="apple-mobile-web-app-title" content="Other console" />
    <title>Admin console</title>
  </head><body>hello</body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_synaplan_check.rb <plugins directory>"
load File.join(plugins_directory, "synaplan.rb")

plugin = Plugin.plugins.fetch(0)
body_matches = plugin.matches.select { |match| match[:search] == "body" }
abort "expected at least one body match" if body_matches.empty?
regexps = body_matches.map { |match| Regexp.new(match[:regexp]) }

def matches_any?(regexps, body)
  regexps.any? { |regexp| !body.scan(regexp).empty? }
end

cases = {
  "real Synaplan landing" => [LANDING, true],
  "Apple title and title" => [APPLE_ONLY, true],
  "manifest and title" => [MANIFEST_ONLY, true],
  "title-only page" => [TITLE_ONLY, false],
  "other product" => [OTHER_PRODUCT, false],
  "backend 404" => [BACKEND_404, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = matches_any?(regexps, body)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_synaplan_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
