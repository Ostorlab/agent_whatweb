# Behavioral check for the EleSync plugin's product-specific markers.
#
# Usage: ruby plugin_elesync_check.rb <plugins directory>
# Exits 1 if a genuine EleSync dashboard or login document does not match, or a
# lookalike that merely names the product matches.

class Plugin
  @plugins = []

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  %i[
    aggressive authors description dorks matches name passive version website
  ].each do |attribute|
    define_method(attribute) do |value = nil|
      instance_variable_set("@#{attribute}", value) unless value.nil?
      instance_variable_get("@#{attribute}")
    end

    define_method("#{attribute}=") do |value|
      instance_variable_set("@#{attribute}", value)
    end
  end
end

DASHBOARD = <<~HTML
  <!DOCTYPE html>
  <html lang="en" data-theme="cosmic"><head>
  <meta charset="UTF-8">
  <meta name="apple-mobile-web-app-title" content="EleSync">
  <link rel="manifest" href="/static/manifest.json">
  <title>EleSync</title>
  <link rel="stylesheet" href="/static/dashboard-command-center.css">
  </head><body></body></html>
HTML

LOGIN = <<~HTML
  <!doctype html>
  <html><head>
  <title>Sign in to EleSync</title>
  <link rel="stylesheet" href="/static/login.css">
  <script src="/static/login.js"></script>
  </head><body><h1>EleSync</h1></body></html>
HTML

MARKETING_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head>
  <title>EleSync — Your private AI workspace</title>
  </head><body>EleSync marketing page.</body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html>
  <html><head><title>EleSync</title></head><body></body></html>
HTML

UNRELATED_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>Some other dashboard</title></head><body></body></html>
HTML

DASHBOARD_ASSET_WRONG_TITLE = <<~HTML
  <!doctype html>
  <html><head>
  <title>Some other dashboard</title>
  <link rel="stylesheet" href="/static/dashboard-command-center.css">
  </head><body></body></html>
HTML

LOGIN_ASSET_WRONG_TITLE = <<~HTML
  <!doctype html>
  <html><head>
  <title>Sign in</title>
  <script src="/static/login.js"></script>
  </head><body></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "elesync.rb")

if Plugin.plugins.empty?
  warn "FAIL: elesync.rb did not register a plugin"
  exit 1
end

plugin = Plugin.plugins.first
unless plugin.name == "EleSync"
  warn "FAIL: EleSync plugin name expected \"EleSync\", got #{plugin.name.inspect}"
  exit 1
end

matches = plugin.matches || []
unless matches.any? { |match| match.is_a?(Hash) && match[:search] == "body" }
  warn "FAIL: EleSync plugin defines no :search => body match entry"
  exit 1
end

regexps = matches.filter_map do |match|
  next unless match.is_a?(Hash)
  next unless match[:search].nil? || match[:search] == "body"
  next unless match.key?(:regexp) && !match[:regexp].nil?

  match[:regexp]
end
if regexps.empty?
  warn "FAIL: EleSync plugin has no nil/body :regexp match entry"
  exit 1
end

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

fixtures = [
  [DASHBOARD, true, "dashboard"],
  [LOGIN, true, "login"],
  [MARKETING_LOOKALIKE, false, "marketing lookalike"],
  [TITLE_ONLY, false, "title-only lookalike"],
  [UNRELATED_LOOKALIKE, false, "unrelated lookalike"],
  [DASHBOARD_ASSET_WRONG_TITLE, false, "dashboard asset with wrong title"],
  [LOGIN_ASSET_WRONG_TITLE, false, "login asset with wrong title"],
]

fixtures.each do |page, expected, label|
  actual = matched?(regexps, page)
  next if actual == expected

  warn "FAIL: #{label} expected match=#{expected}, got #{actual}"
  exit 1
end

puts "EleSync plugin check passed"
