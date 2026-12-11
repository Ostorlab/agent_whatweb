# Behavioral check for the XX-Net plugin's landing markers.
#
# Usage: ruby plugin_xxnet_check.rb <plugins directory>
# Exits 1 if a genuine XX-Net landing does not match, or a lookalike does.
# The vulnerable and fixed fixtures differ by their version text.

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
      <meta http-equiv="Content-Type" content="text/html" charset="UTF-8">
      <title>XX-Net</title>
      <link rel="icon" href='/img/XX-Net/favicon.ico'>
  </head>
  <body><div id="version_on_logo">5.16.7</div></body>
  </html>
HTML

FIXED = VULNERABLE.sub("5.16.7", "5.16.8")

TITLE_ONLY = "<!doctype html><html><head><title>XX-Net</title></head><body>XX-Net documentation.</body></html>"
FAVICON_ONLY = "<!doctype html><html><head><title>Proxy console</title><link rel=\"icon\" href=\"/img/XX-Net/favicon.ico\"></head><body></body></html>"
OTHER_PRODUCT = "<!doctype html><html><head><title>Other proxy</title></head><body>This page mentions XX-Net in prose and uses /img/XX-Net in text only.</body></html>"

plugins_directory = ARGV[0] or abort "usage: ruby plugin_xxnet_check.rb <plugins directory>"
load File.join(plugins_directory, "xxnet.rb")

plugin = Plugin.plugins.fetch(0)
body_matches = plugin.matches.select { |match| match[:search] == "body" }
abort "expected at least one body match" if body_matches.empty?

body_regexps = body_matches.map { |match| Regexp.new(match[:regexp]) }

cases = {
  "real XX-Net 5.16.7 landing" => [VULNERABLE, true],
  "real XX-Net fixed landing" => [FIXED, true],
  "title-only page" => [TITLE_ONLY, false],
  "favicon-only page" => [FAVICON_ONLY, false],
  "other product mentioning XX-Net" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = body_regexps.any? { |regexp| !body.scan(regexp).empty? }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_xxnet_check: all #{cases.length} cases passed"
  exit 0
end

warn failures.join("\n")
exit 1
