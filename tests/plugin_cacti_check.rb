# Behavioral check for the Cacti login markers and footer version.
#
# Usage: ruby plugin_cacti_check.rb <plugins directory>
# Exits 1 if a genuine Cacti landing does not match, a lookalike matches, or
# the footer version is not extracted.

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

  def respond_to_missing?(_name, _include_private)
    ALLOWED.include?(_name)
  end
end

CACTI_1_2_31 = <<~HTML
  <!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
  <html><head><title>Login to Cacti</title></head>
  <body class='loginBody'><div class='cactiLoginLogo'></div>
  <form id='login' method='post' action='index.php'></form>
  <div class='versionInfo'>Version 1.2.31 | (c) 2004-2026 - The Cacti Group</div>
  </body></html>
HTML

CACTI_1_2_32_FIXED = <<~HTML
  <!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
  <html><head><title>Login to Cacti</title></head>
  <body class='loginBody'><div class='cactiLoginLogo'></div>
  <form id='login' method='post' action='index.php'></form>
  <div class='versionInfo'>Version 1.2.32 | (c) 2004-2026 - The Cacti Group</div>
  </body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Login to Cacti</title></head>
  <body><h1>Cacti documentation</h1></body></html>
HTML

MARKER_ONLY = <<~HTML
  <!doctype html><html><head><title>Acme monitoring</title></head>
  <body><div class='cactiLoginLogo'></div><div class='versionInfo'>Version 9.9.9 |</div></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head><title>Acme Dashboard</title></head>
  <body><div class='dashboardLogo'></div><div class='versionInfo'>Version 2.0.0 |</div></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_cacti_check.rb <plugins directory>"
load File.join(plugins_directory, "cacti.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected two body matches" unless plugin.matches.length == 2
plugin.matches.each { |match| abort "expected :search => body" unless match[:search] == "body" }
body_regexp = Regexp.new(plugin.matches.fetch(0)[:regexp])
version_regexp = Regexp.new(plugin.matches.fetch(1)[:version])

# WhatWeb applies each match independently: a plugin match fires when either
# regexp matches, so both must reject a lookalike.
def matches_any(body, body_regexp, version_regexp)
  !body.scan(body_regexp).empty? || !body.scan(version_regexp).empty?
end

cases = {
  "Cacti 1.2.31 login" => [CACTI_1_2_31, true],
  "Cacti 1.2.32 fixed login" => [CACTI_1_2_32_FIXED, true],
  "title-only page" => [TITLE_ONLY, false],
  "marker-only lookalike" => [MARKER_ONLY, false],
  "other product" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = matches_any(body, body_regexp, version_regexp)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

versions = {
  "Cacti 1.2.31" => [CACTI_1_2_31, "1.2.31"],
  "Cacti 1.2.32" => [CACTI_1_2_32_FIXED, "1.2.32"],
}
versions.each do |name, (body, expected)|
  match_data = body.match(version_regexp)
  actual = match_data && match_data[1]
  failures << "#{name}: expected version #{expected}, got #{actual.inspect}" if actual != expected
end

if failures.empty?
  puts "plugin_cacti_check: all #{cases.length} marker cases and #{versions.length} version cases passed"
else
  warn failures.join("\n")
  exit 1
end
