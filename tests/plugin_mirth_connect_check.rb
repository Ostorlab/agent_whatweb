# Behavioral check for the Mirth Connect family plugin's landing markers.
#
# Usage: ruby plugin_mirth_connect_check.rb <plugins directory>
# Exits 1 if a real product landing does not match or a lookalike matches.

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

# The real Open Integration Engine 4.6.0 landing served from the release
# distribution (abridged style block; the markers are verbatim).
OIE_LANDING = <<~HTML
  <!-- SPDX-FileCopyrightText: 2025 Open Integration Engine Contributors -->
  <!DOCTYPE html>
  <html lang="en">
  <head>
      <meta charset="UTF-8">
      <title>Open Integration Engine</title>
      <link rel="icon" type="image/png" href="images/oie_logo_only_white_background_48x48.png" />
  </head>
  <body>
      <header class="header">
          <img src="images/oie_logo_bottom_text.svg" alt="Open Integration Engine Logo" class="logo">
      </header>
      <main class="main-content">
          <h1>Service Available</h1>
          <p>The backend service is running.</p>
          <p>You can also explore the Client API at the link below.</p>
          <a href="/api" class="api-link">Go to API</a>
      </main>
  </body>
  </html>
HTML

MIRTH_LANDING = OIE_LANDING.sub("Open Integration Engine", "Mirth Connect")
BRIDGELINK_LANDING = OIE_LANDING.sub("Open Integration Engine", "BridgeLink")
LOOKALIKE = <<~HTML
  <!DOCTYPE html><html><head><title>Service Available</title></head>
  <body><h1>Service Available</h1><a href="/api">Go to API</a></body></html>
HTML
PROSE_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Integration platform</title></head>
  <body><h1>Service Available</h1><p>This dashboard is compatible with Mirth Connect.</p>
  <a href="/api">Go to API</a></body></html>
HTML
TITLE_ONLY = "<!DOCTYPE html><html><head><title>Mirth Connect</title></head><body>Mirth Connect</body></html>"
NO_API_LINK = OIE_LANDING.sub('<a href="/api" class="api-link">Go to API</a>', "")

plugins_directory = ARGV[0] or abort "usage: ruby plugin_mirth_connect_check.rb <plugins directory>"
load File.join(plugins_directory, "mirth_connect.rb")

plugin = Plugin.plugins.fetch(0)
identity = plugin.matches.find { |match| match[:regexp].is_a?(Regexp) }
abort "expected an identity match" if identity.nil?
identity_regexp = Regexp.new(identity[:regexp])

cases = {
  "real Open Integration Engine landing" => [OIE_LANDING, true],
  "Mirth Connect landing" => [MIRTH_LANDING, true],
  "BridgeLink landing" => [BRIDGELINK_LANDING, true],
  "generic Service Available lookalike" => [LOOKALIKE, false],
  "prose mention without the exact title" => [PROSE_ONLY, false],
  "title-only page" => [TITLE_ONLY, false],
  "landing without the API link" => [NO_API_LINK, false],
}

failures = cases.filter_map do |name, (body, expected_match)|
  matched = !body.scan(identity_regexp).empty?
  matched == expected_match ? nil : "#{name}: expected #{expected_match}, got #{matched}"
end

if failures.empty?
  puts "plugin_mirth_connect_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
