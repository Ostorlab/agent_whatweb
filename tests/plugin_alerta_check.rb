# Behavioral check for the Alerta plugin's product-specific markers.
#
# Usage: ruby plugin_alerta_check.rb <plugins directory>
# Exits 1 if a genuine Alerta landing does not match or a lookalike does.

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

API_INDEX = <<~JSON
  {"status": "ok", "uri": "https://alerta.example/", "data": {"description": "Alerta API"},
   "links": [{"rel": "api.index", "href": "https://alerta.example/", "method": "GET,OPTIONS"}]}
JSON

CONSOLE_LANDING = <<~HTML
  <!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
  <title>Alerta</title>
  <meta name="application-name" content="Alerta"/>
  <link rel="icon" href="favicon-32x32.png"></head>
  <body><div id="app"></div></body></html>
HTML

REORDERED_CONSOLE = <<~HTML
  <!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
  <meta content="Alerta" name="application-name"/>
  <title>Alerta</title></head>
  <body><div id="app"></div></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Alerta</title></head>
  <body>Alerta is a monitoring tool discussed in this documentation page.</body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!DOCTYPE html><html><head><title>Acme Console</title>
  <meta name="application-name" content="Acme"/></head>
  <body><div id="app">Alerta API is mentioned only in text.</div></body></html>
HTML

GENERIC_JSON = <<~JSON
  {"status": "ok", "data": {"description": "Monitoring API"}, "links": []}
JSON

plugins_directory = ARGV[0] or abort "usage: ruby plugin_alerta_check.rb <plugins directory>"
load File.join(plugins_directory, "alerta.rb")

plugin = Plugin.plugins.fetch(0)
regexps = plugin.matches.map { |match| [match[:search], Regexp.new(match[:regexp])] }
abort "expected every match to search the body" unless regexps.all? { |search, _| search == "body" }

matches_any = lambda do |body|
  regexps.any? { |_, regexp| !body.scan(regexp).empty? }
end

cases = {
  "Alerta API index" => [API_INDEX, true],
  "Alerta console landing" => [CONSOLE_LANDING, true],
  "Alerta console with reordered meta attributes" => [REORDERED_CONSOLE, true],
  "title-only page" => [TITLE_ONLY, false],
  "other product with a mention" => [OTHER_PRODUCT, false],
  "generic JSON index" => [GENERIC_JSON, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = matches_any.call(body)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_alerta_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
