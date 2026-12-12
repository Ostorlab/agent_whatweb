# Behavioral check for the HAProxy OpenManager plugin's landing markers.
#
# Usage: ruby plugin_haproxy_openmanager_check.rb <plugins directory>
# Exits 1 if a genuine HAProxy OpenManager landing does not match, or a
# lookalike does. The product's frontend landing is the same shell for the
# vulnerable 1.8.9 and fixed 1.8.10 releases; the release is not in the HTML.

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
  <!DOCTYPE html>
  <html lang="en">
    <head>
      <meta charset="utf-8" />
      <link rel="icon" href="/favicon.ico" />
      <meta name="viewport" content="width=device-width, initial-scale=1" />
      <meta name="theme-color" content="#000000" />
      <meta
        name="description"
        content="HAProxy Multi-Cluster Load Balancer Management"
      />
      <title>HAProxy OpenManager</title>
    </head>
    <body>
      <noscript>You need to enable JavaScript to run this app.</noscript>
      <div id="root"></div>
    </body>
  </html>
HTML

FIXED = VULNERABLE.sub(
  "</body>", "<!-- backend release 1.8.10 is not exposed on the landing --></body>"
)

TITLE_ONLY = "<!doctype html><html><head><title>HAProxy OpenManager</title></head><body>HAProxy documentation.</body></html>"
DESCRIPTION_ONLY = "<!doctype html><html><head><title>HAProxy dashboard</title><meta name=\"description\" content=\"HAProxy Multi-Cluster Load Balancer Management\" /></head><body></body></html>"
OTHER_PRODUCT = "<!doctype html><html><head><title>Other proxy</title></head><body>This page mentions HAProxy OpenManager and load balancer management in prose.</body></html>"
OPENAPI = '{"openapi":"3.1.0","info":{"title":"HAProxy Open Manager API","version":"1.8.9"}}'

plugins_directory = ARGV[0] or abort "usage: ruby plugin_haproxy_openmanager_check.rb <plugins directory>"
load File.join(plugins_directory, "haproxy_openmanager.rb")

plugin = Plugin.plugins.fetch(0)
body_matches = plugin.matches.select { |match| match[:search] == "body" }
abort "expected at least one body match" if body_matches.empty?

body_regexps = body_matches.map { |match| Regexp.new(match[:regexp]) }

cases = {
  "real vulnerable 1.8.9 landing" => [VULNERABLE, true],
  "real fixed 1.8.10 landing" => [FIXED, true],
  "title-only page" => [TITLE_ONLY, false],
  "description-only page" => [DESCRIPTION_ONLY, false],
  "other product mentioning HAProxy OpenManager" => [OTHER_PRODUCT, false],
  "backend OpenAPI document (not the landing)" => [OPENAPI, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = body_regexps.any? { |regexp| !body.scan(regexp).empty? }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_haproxy_openmanager_check: all #{cases.length} cases passed"
  exit 0
end

warn failures.join("\n")
exit 1
