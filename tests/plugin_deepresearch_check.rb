# Behavioral check for the DeepResearch plugin's product-specific markers.
#
# Usage: ruby plugin_deepresearch_check.rb <plugins directory>
# Exits 1 if a genuine landing or the operator Basic challenge does not match,
# or a lookalike body/header does.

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
  <!DOCTYPE html><html lang="en"><head><title>DeepResearch</title></head>
  <body>
    <div class="brand"><span class="brand-icon"><i class="ri-search-eye-line"></i></span> DeepResearch</div>
    <div id="sessions-panel"></div>
    <div id="config-panel"></div>
  </body></html>
HTML

TITLE_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>DeepResearch</title></head>
  <body>DeepResearch documentation and release notes.</body></html>
HTML

CONFIG_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Research console</title></head>
  <body><div id="sessions-panel"></div><div id="config-panel"></div></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!DOCTYPE html><html><head><title>Admin console</title></head>
  <body>hello</body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_deepresearch_check.rb <plugins directory>"
load File.join(plugins_directory, "deepresearch.rb")

plugin = Plugin.plugins.fetch(0)
body_match = plugin.matches.find { |match| match[:search] == "body" }
header_match = plugin.matches.find { |match| match[:search] == "headers[www-authenticate]" }
abort "expected a body match" if body_match.nil?
abort "expected a WWW-Authenticate header match" if header_match.nil?

body_regexp = Regexp.new(body_match[:regexp])
header_regexp = Regexp.new(header_match[:regexp])

body_cases = {
  "DeepResearch landing" => [LANDING, true],
  "title-only page" => [TITLE_ONLY, false],
  "session/config panels without the title" => [CONFIG_ONLY, false],
  "other product" => [OTHER_PRODUCT, false],
}
header_cases = {
  'operator Basic challenge' => ['Basic realm="DeepResearch", charset="UTF-8"', true],
  'other Basic realm' => ['Basic realm="Other product"', false],
  'bearer challenge' => ["Bearer", false],
}

failures = body_cases.filter_map do |name, (body, expected)|
  actual = !body.scan(body_regexp).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
failures.concat(header_cases.filter_map do |name, (header, expected)|
  actual = !header.scan(header_regexp).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end)

if failures.empty?
  puts "plugin_deepresearch_check: all #{body_cases.length + header_cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
