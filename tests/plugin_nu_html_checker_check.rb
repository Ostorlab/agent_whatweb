# Behavioral check for the Nu Html Checker plugin's landing match.
#
# Usage: ruby plugin_nu_html_checker_check.rb <plugins directory>
# Exits 1 if a genuine checker landing does not match, a lookalike matches, or
# the advertised version is not extracted. When WHATWEB_BINARY is set, the
# fixtures are also run through the real WhatWeb runtime.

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

plugins_directory = ARGV[0]
load File.join(plugins_directory, "nu_html_checker.rb")
plugin = Plugin.plugins.last

product_match = plugin.matches.find { |candidate| candidate[:search] == "body" }
version_match = plugin.matches.find { |candidate| candidate.key?(:version) }

failures = []
failures << "plugin name is not Nu Html Checker" unless plugin.name == "Nu Html Checker"
failures << "plugin website is wrong" unless plugin.website == "https://validator.github.io/validator/"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no product body match" if product_match.nil?
failures << "no version match" if version_match.nil?
product_regexp = product_match && product_match[:regexp]
version_regexp = version_match && version_match[:version]
failures << "no product regexp" if product_regexp.nil?
failures << "no version regexp" if version_regexp.nil?

real_vulnerable = <<~HTML
  <!DOCTYPE html>
  <html lang="en"><head><link href="icon.png" rel="icon">
  <title>Ready to check  - Nu Html Checker</title>
  <meta name="viewport" content="width=device-width, initial-scale=1"></head>
  <body><div id="banner"><h1 id="title"><a href="."><span>Nu Html Checker</span></a></h1></div>
  <p class="disclaimer">This tool is an ongoing experiment</p>
  <form method="get"><input type="url" name="doc" id="doc"></form>
  <div id="about"><p><a href="about.html">About this checker</a> •
  <span class="version">Version: 20.6.30</span></p></div></body></html>
HTML

real_fixed = <<~HTML
  <!DOCTYPE html>
  <html lang="en"><head><link href="icon.png" rel="icon">
  <title>Ready to check  - Nu Html Checker</title></head>
  <body><div id="banner"><h1 id="title"><a href="."><span>Nu Html Checker</span></a></h1></div>
  <form method="get"><input type="url" name="doc" id="doc"></form>
  <div id="about"><p><a href="about.html">About this checker</a> •
  <a href="about.html#issues">Report an issue</a></p></div></body></html>
HTML

minified = '<!doctype html><html><head><title>Ready to check - Nu Html Checker</title></head><body><h1 id="title"><span>Nu Html Checker</span></h1><span class="version">Version: 26.12.22</span></body></html>'
uppercase = '<HTML><HEAD><TITLE>Ready to check - Nu Html Checker</TITLE></HEAD><BODY><H1 ID="title"><SPAN>Nu Html Checker</SPAN></H1><SPAN CLASS="version">Version: 20.6.30</SPAN></BODY></HTML>'
attributes = "<html><head><title lang=\"en\">\n  Ready to check - Nu Html Checker\n</title></head><body><h1 class=\"banner\" id=\"title\"><a href=\".\"><span>Nu Html Checker</span></a></h1><span class=\"version\">Version: 20.6.30</span></body></html>"
title_only = '<html><head><title>Ready to check - Nu Html Checker</title></head><body><p>No heading.</p></body></html>'
heading_only = '<html><head><title>Engineering blog</title></head><body><h1 id="title"><span>Nu Html Checker</span></h1></body></html>'
prose = '<html><head><title>Engineering blog</title></head><body><p>We run Nu Html Checker in CI.</p></body></html>'
other_product = '<html><head><title>Validator Service</title></head><body><h1 id="title"><span>Other</span></h1></body></html>'
version_only = '<html><head><title>Build notes</title></head><body><span class="version">Version: 20.6.30</span></body></html>'

# name => [body, expected_product, expected_version]
cases = {
  "real 20.6.30 landing" => [real_vulnerable, true, "20.6.30"],
  "real 26.12.22 landing without a version" => [real_fixed, true, nil],
  "minified landing" => [minified, true, "26.12.22"],
  "case-insensitive tags" => [uppercase, true, "20.6.30"],
  "title and heading attributes/newlines" => [attributes, true, "20.6.30"],
  "title without the heading" => [title_only, false, nil],
  "heading without the title" => [heading_only, false, nil],
  "product name in prose" => [prose, false, nil],
  "other product" => [other_product, false, nil],
  "version string without product markers" => [version_only, false, nil],
}

if product_regexp && version_regexp
  cases.each do |name, (body, expected_product, expected_version)|
    actual_product = body.match?(product_regexp)
    failures << "#{name}: expected product #{expected_product}, got #{actual_product}" if actual_product != expected_product
    next unless expected_product

    match = body.match(version_regexp)
    actual_version = match && match[1]
    failures << "#{name}: expected version #{expected_version.inspect}, got #{actual_version.inspect}" if actual_version != expected_version
  end
end

require "tempfile"

Tempfile.create(["nu_html_checker_misspelled", ".rb"]) do |broken_plugin|
  broken_plugin.write(<<~RUBY)
    Plugin.define do
      name "Broken"
      websit "https://example.test"
    end
  RUBY
  broken_plugin.flush
  begin
    load broken_plugin.path
    failures << "misspelled DSL attribute in a plugin was accepted"
  rescue NoMethodError
    # expected
  end
end

abort failures.join("\n") unless failures.empty?
puts "nu_html_checker: all #{cases.length} landing cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (body, expected_product, expected_version)|
    [name, [body, expected_product, expected_version, 200]]
  end
  check_whatweb_runtime("Nu Html Checker", "nu_html_checker.rb", runtime_cases, plugins_directory)
end
