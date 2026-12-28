# Behavioral check for the GoBackup plugin's landing match.
#
# Usage: ruby plugin_gobackup_check.rb <plugins directory>
# Exits 1 if a genuine GoBackup WebUI landing does not match, or a lookalike
# matches. When WHATWEB_BINARY is set, the body fixtures are also run through
# the real WhatWeb runtime.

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
load File.join(plugins_directory, "gobackup.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "body" }

failures = []
failures << "plugin name is not GoBackup" unless plugin.name == "GoBackup"
failures << "plugin website is wrong" unless plugin.website == "https://github.com/gobackup/gobackup"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no body match" if match.nil?
regexp = match && match[:regexp]
failures << "no regexp" if regexp.nil?

real_landing = <<~HTML
  <!DOCTYPE html>
  <html lang="en">

  <head>
    <meta charset="UTF-8" />
    <link rel="icon" type="image/png"
      href="https://user-images.githubusercontent.com/5518/205909959-12b92929-4ac5-4bb5-9111-6f9a3ed76cf6.png" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>GoBackup WebUI</title>
    <script type="module" crossorigin src="/assets/index-487974a2.js"></script>
    <link rel="stylesheet" href="/assets/index-c7105f3a.css">
  </head>

  <body>
    <div id="root"></div>

  </body>

  </html>
HTML

minified_landing =
  '<!doctype html><html><head><title>GoBackup WebUI</title></head><body><div id="root"></div></body></html>'
root_before_title =
  '<html><body><div id="root"></div><title>GoBackup WebUI</title></body></html>'
title_with_attributes =
  "<html><head><title lang=\"en\">\n  GoBackup WebUI\n</title></head><body><div id=\"root\"></div></body></html>"
uppercase_title =
  '<html><head><TITLE>GoBackup WebUI</TITLE></head><body><DIV ID="root"></DIV></body></html>'
title_only = '<html><head><title>GoBackup WebUI</title></head><body><div id="app"></div></body></html>'
root_only = '<html><head><title>Backup Admin</title></head><body><div id="root"></div></body></html>'
prose = '<html><body><p>GoBackup WebUI is documented here.</p><div id="root"></div></body></html>'
other_product = '<html><head><title>Backup App</title></head><body><div id="root"></div></body></html>'
far_apart =
  '<html><head><title>GoBackup WebUI</title></head><body>' + ("<!-- filler -->" * 2000) + '<div id="root"></div></body></html>'

# Each case: name => [expected_match, body].
cases = {
  "real 3.1.2 landing" => [true, real_landing],
  "minified landing" => [true, minified_landing],
  "root element before title" => [true, root_before_title],
  "title with attributes and newlines" => [true, title_with_attributes],
  "case-insensitive TITLE" => [true, uppercase_title],
  "title only without the SPA root" => [false, title_only],
  "SPA root without the GoBackup title" => [false, root_only],
  "product name in prose" => [false, prose],
  "other product title with an SPA root" => [false, other_product],
  "title and root separated beyond the variants window" => [false, far_apart],
}

if regexp
  cases.each do |name, (expected, body)|
    actual = body.match?(regexp)
    failures << "#{name}: expected #{expected}, got #{actual}" if actual != expected
  end
end

require "tempfile"

Tempfile.create(["gobackup_misspelled", ".rb"]) do |broken_plugin|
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
    # expected: loading a plugin with an unknown DSL attribute fails
  end
end

abort failures.join("\n") unless failures.empty?
puts "gobackup: all #{cases.length} landing cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (expected, body)|
    [name, [body, expected, nil, 200]]
  end
  check_whatweb_runtime("GoBackup", "gobackup.rb", runtime_cases, plugins_directory)
end
