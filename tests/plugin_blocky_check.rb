# Behavioral check for the blocky plugin's product markers and release.
#
# Usage: ruby plugin_blocky_check.rb <plugins directory>
# Exits 1 if a genuine blocky landing does not match, the release is not
# extracted, or a lookalike matches.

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

LANDING_035 = <<~HTML
  <!DOCTYPE html>
  <html>
  <head>
      <title>blocky</title>
  </head>
  <body>
      <h1>blocky</h1>
      <ul>
          <li><a href="/docs/openapi.yaml">Rest API Documentation (OpenAPI)</a></li>
          <li><a href="/static/rapidoc.html">Interactive Rest API Documentation (RapiDoc)</a></li>
          <li><a href="/docs/config.schema.json">Configuration JSON Schema</a></li>
          <li><a href="/debug/">Go Profiler</a></li>
      </ul>
      <p><span class="small">Version v0.35.0   Build time 20260905-163954</span></p>
      <footer>
          <p>Blocky is free and open source, built in spare time</p>
      </footer>
  </body>
  </html>
HTML

LANDING_036 = LANDING_035.sub("v0.35.0", "v0.36.0")
NO_VERSION = LANDING_035.sub(
  '<p><span class="small">Version v0.35.0   Build time 20260905-163954</span></p>',
  ""
)
TITLE_ONLY = "<!DOCTYPE html><html><head><title>blocky</title></head><body>blocky</body></html>"
H1_ONLY = "<!DOCTYPE html><html><body><h1>blocky</h1><p>Blocky is free and open source</p></body></html>"
FOOTER_MISSING = LANDING_035.sub("Blocky is free and open source", "A DNS proxy")
OTHER_PRODUCT = <<~HTML
  <!DOCTYPE html><html><head><title>adblock dashboard</title></head><body>
  <h1>blocky-compatible dashboard</h1><p>Blocky is free and open source</p>
  <p>Version v1.2.3 Build time 20260101</p></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_blocky_check.rb <plugins directory>"
load File.join(plugins_directory, "blocky.rb")

plugin = Plugin.plugins.fetch(0)
identity = plugin.matches.find { |match| match[:regexp].is_a?(Regexp) }
version = plugin.matches.find { |match| match[:version].is_a?(Regexp) }
abort "expected an identity match" if identity.nil?
abort "expected a version match" if version.nil?

identity_regexp = Regexp.new(identity[:regexp])
version_regexp = Regexp.new(version[:version])

cases = {
  "real blocky 0.35.0 landing" => [LANDING_035, true, "0.35.0"],
  "real blocky 0.36.0 landing" => [LANDING_036, true, "0.36.0"],
  "landing without a rendered release" => [NO_VERSION, true, nil],
  "title-only page" => [TITLE_ONLY, false, nil],
  "heading and footer without the exact title" => [H1_ONLY, false, nil],
  "footer missing" => [FOOTER_MISSING, false, nil],
  "other product mentioning blocky" => [OTHER_PRODUCT, false, nil],
}

failures = cases.filter_map do |name, (body, expected_match, expected_version)|
  matched = !body.scan(identity_regexp).empty?
  version_matched = !body.scan(version_regexp).empty?
  extracted = body[version_regexp, 1]
  problems = []
  problems << "expected identity #{expected_match}, got #{matched}" if matched != expected_match
  problems << "expected version #{expected_version.inspect}, got #{extracted.inspect}" if extracted != expected_version
  if expected_match == false && version_matched
    problems << "version regexp matched a lookalike without the identity markers"
  end
  problems.empty? ? nil : "#{name}: #{problems.join(', ')}"
end

if failures.empty?
  puts "plugin_blocky_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
