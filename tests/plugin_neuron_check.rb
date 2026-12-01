# Behavioral check for the Neuron plugin's product markers.
#
# Usage: ruby plugin_neuron_check.rb <plugins directory>
# Exits 1 if a genuine Neuron landing does not match, or a lookalike does.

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
  <!DOCTYPE html><html lang=""><head><meta charset="utf-8">
  <link rel="icon" href="/web/favicon.ico">
  <title>Neuron</title>
  <link href="/web/css/chunk-0179b652.24f21624.css" rel="prefetch">
  <script src="/web/js/chunk-vendors.7f11ca3a.js"></script>
  <script src="/web/js/app.86322c93.js"></script>
  </head><body><div id="app"></div></body></html>
HTML

TITLE_ONLY = "<!DOCTYPE html><html><head><title>Neuron</title></head><body>Neuron</body></html>"
ASSETS_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Other dashboard</title>
  <link rel="icon" href="/web/favicon.ico">
  <script src="/web/js/app.1.js"></script>
  </head><body></body></html>
HTML
OTHER_PRODUCT = <<~HTML
  <!DOCTYPE html><html><head><title>Neuron</title>
  <link rel="icon" href="/static/favicon.ico">
  <script src="/static/js/app.1.js"></script>
  </head><body>Another product named Neuron.</body></html>
HTML
EMQX_PAGE = <<~HTML
  <!DOCTYPE html><html><head><title>EMQX Dashboard</title>
  <link rel="icon" href="/static/favicon.ico">
  </head><body>EMQX broker</body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_neuron_check.rb <plugins directory>"
load File.join(plugins_directory, "neuron.rb")

plugin = Plugin.plugins.fetch(0)
body_match = plugin.matches.find { |match| match[:search] == "body" }
abort "expected a body match" if body_match.nil?

body_regexp = Regexp.new(body_match[:regexp])

cases = {
  "real Neuron dashboard landing" => [LANDING, true],
  "title-only page" => [TITLE_ONLY, false],
  "assets without the Neuron title" => [ASSETS_ONLY, false],
  "other product called Neuron" => [OTHER_PRODUCT, false],
  "EMQX broker dashboard" => [EMQX_PAGE, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(body_regexp).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_neuron_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
