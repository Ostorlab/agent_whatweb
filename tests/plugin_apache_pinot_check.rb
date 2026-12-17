# Behavioral check for the Apache Pinot plugin's product-specific markers.
#
# Usage: ruby plugin_apache_pinot_check.rb <plugins directory>
# Exits 1 if a genuine Pinot Controller landing or response header does not
# match, or a lookalike that merely names the product matches.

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

LANDING = <<~HTML
  <!DOCTYPE html>
  <html lang="en">
  <head>
      <meta charset="utf-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" />
      <meta name="description" content="Pinot Controller UI" />
      <title>Apache Pinot</title>
      <link rel="shortcut icon" href="images/favicon.ico" type="image/x-icon" />
      <link rel="icon" href="images/favicon.ico" type="image/x-icon" />
  </head>
  <body>
      <div id="app"></div>
      <noscript>
          Please enable JavaScript to use Apache Pinot UI
      </noscript>
  </body>
  </html>
HTML

HEADERS = <<~HEADERS
  HTTP/1.1 200 OK\r
  Pinot-Controller-Host: pinot-controller\r
  Pinot-Controller-Version: Unknown\r
  Content-Type: text/html\r
HEADERS

MARKETING_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>Apache Pinot - real-time analytics</title></head>
  <body>Apache Pinot is an open-source OLAP datastore.</body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html>
  <html><head><title>Apache Pinot</title></head><body></body></html>
HTML

SWAGGER_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>Swagger UI</title>
  <meta name="description" content="Pinot Controller API" /></head>
  <body>Pinot Controller API</body></html>
HTML

UNRELATED = <<~HTML
  <!doctype html>
  <html><head><title>Some other dashboard</title></head><body></body></html>
HTML

HEADER_LOOKALIKE = <<~HEADERS
  HTTP/1.1 200 OK\r
  X-Powered-By: Pinot-Controller-Host\r
  Content-Type: text/html\r
HEADERS

plugins_directory = ARGV[0]
load File.join(plugins_directory, "apache_pinot.rb")

if Plugin.plugins.empty?
  warn "FAIL: apache_pinot.rb did not register a plugin"
  exit 1
end

plugin = Plugin.plugins.first
unless plugin.name == "Apache Pinot"
  warn "FAIL: plugin name expected \"Apache Pinot\", got #{plugin.name.inspect}"
  exit 1
end

matches = plugin.matches || []
body_regexps = matches.filter_map do |match|
  next unless match.is_a?(Hash)
  next unless match[:search] == "body"
  next unless match.key?(:regexp) && !match[:regexp].nil?

  match[:regexp]
end
header_regexps = matches.filter_map do |match|
  next unless match.is_a?(Hash)
  next unless match[:search] == "headers"
  next unless match.key?(:regexp) && !match[:regexp].nil?

  match[:regexp]
end
if body_regexps.empty? || header_regexps.empty?
  warn "FAIL: plugin must define body and header regexp matches"
  exit 1
end

fixtures = [
  [LANDING, :body, true, "real Controller UI landing"],
  [HEADERS, :headers, true, "real Controller response headers"],
  [MARKETING_LOOKALIKE, :body, false, "marketing lookalike"],
  [TITLE_ONLY, :body, false, "title-only lookalike"],
  [SWAGGER_LOOKALIKE, :body, false, "Swagger lookalike"],
  [UNRELATED, :body, false, "unrelated lookalike"],
  [HEADER_LOOKALIKE, :headers, false, "header-value lookalike"],
]

fixtures.each do |page, kind, expected, label|
  patterns = kind == :body ? body_regexps : header_regexps
  actual = patterns.any? { |pattern| page.match?(pattern) }
  next if actual == expected

  warn "FAIL: #{label} expected match=#{expected}, got #{actual}"
  exit 1
end

puts "Apache Pinot plugin check passed"
