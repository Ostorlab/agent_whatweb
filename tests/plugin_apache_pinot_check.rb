# Behavioral check for the Apache Pinot plugin's product-specific markers.
#
# Usage: ruby plugin_apache_pinot_check.rb <plugins directory>
# Exits 1 if a genuine Pinot Controller landing or response header does not
# match, or a lookalike that merely names the product matches. When
# WHATWEB_BINARY is set, the landing fixtures are also run through the real
# WhatWeb runtime.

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

CONTROLLER_HEADERS = {
  "Pinot-Controller-Host" => "pinot-controller",
  "Pinot-Controller-Version" => "Unknown",
}.freeze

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

HEADER_LOOKALIKE_HEADERS = {
  "X-Powered-By" => "Pinot-Controller-Host",
}.freeze

plugins_directory = ARGV[0] or abort "usage: ruby plugin_apache_pinot_check.rb <plugins directory>"
load File.join(plugins_directory, "apache_pinot.rb")

plugin = Plugin.plugins.fetch(0)
body_matches = plugin.matches.select { |match| match[:search] == "body" }
header_matches = plugin.matches.select { |match| match[:search] == "headers" }
abort "expected a body match" if body_matches.empty?
abort "expected a header match" if header_matches.empty?

body_regexps = body_matches.filter_map { |match| match[:regexp] }
header_regexps = header_matches.filter_map { |match| match[:regexp] }

# WhatWeb runtime cases: body, expected product, expected version, HTTP status.
body_cases = {
  "real 1.6.0 landing" => [LANDING, true, nil, 200],
  "marketing lookalike" => [MARKETING_LOOKALIKE, false, nil, 200],
  "title-only lookalike" => [TITLE_ONLY, false, nil, 200],
  "Swagger lookalike" => [SWAGGER_LOOKALIKE, false, nil, 200],
  "unrelated lookalike" => [UNRELATED, false, nil, 200],
}

failures = body_cases.filter_map do |name, (page, expected, _version, _status)|
  actual = body_regexps.any? { |pattern| !page.scan(pattern).empty? }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

header_cases = {
  "real Controller headers" => [HEADERS, true],
  "header-value lookalike" => [HEADER_LOOKALIKE, false],
}
failures += header_cases.filter_map do |name, (headers, expected)|
  actual = header_regexps.any? { |pattern| !headers.scan(pattern).empty? }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

abort failures.join("\n") unless failures.empty?

puts "plugin_apache_pinot_check: all #{body_cases.length + header_cases.length} cases passed"

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = body_cases.merge(
    "real Controller headers" => ["", true, nil, 200, "text/html", CONTROLLER_HEADERS],
    "header-value lookalike" => ["", false, nil, 200, "text/html", HEADER_LOOKALIKE_HEADERS],
  )
  check_whatweb_runtime("Apache Pinot", "apache_pinot.rb", runtime_cases, plugins_directory)
end
