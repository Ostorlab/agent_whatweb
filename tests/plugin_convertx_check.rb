# Behavioral check for the ConvertX plugin's product-specific markers.
#
# Usage: ruby plugin_convertx_check.rb <plugins directory>
# Exits 1 if a genuine ConvertX landing does not match or a lookalike does.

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

  def name(value = nil)
    @name = value unless value.nil?
    @name
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(*_args, &_block)
    nil
  end

  def respond_to_missing?(*_args)
    true
  end
end

SETUP = <<~HTML
  <!doctype html><html lang="en"><head><meta charset="UTF-8"/>
  <title>ConvertX | Setup</title>
  <link rel="manifest" href="/site.webmanifest"/>
  </head><body><h1>Welcome to ConvertX!</h1>
  <footer>Powered by </span><a href="https://github.com/C4illin/ConvertX">ConvertX </a><span>v0.20.0</span></footer>
  </body></html>
HTML

LOGIN = <<~HTML
  <!doctype html><html lang="en"><head><meta charset="UTF-8"/>
  <title>ConvertX | Login</title>
  <link rel="manifest" href="/convertx/site.webmanifest"/>
  </head><body><a href="/">ConvertX</a>
  <form><input type="password" name="password"/></form></body></html>
HTML

JSON_SETUP = '{"props":{"title":"ConvertX | Setup","webroot":"/convertx","children":{}}}'

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>ConvertX | Login</title></head>
  <body>ConvertX documentation and a mention of the product name.</body></html>
HTML

MANIFEST_ONLY = <<~HTML
  <!doctype html><html><head><title>Other converter</title>
  <link rel="manifest" href="/site.webmanifest"/></head>
  <body>Other file converter.</body></html>
HTML

UNRELATED = <<~HTML
  <!doctype html><html><head><title>File converter</title></head>
  <body><div id="app">Unrelated.</div></body></html>
HTML

FOOTER_ONLY = <<~HTML
  <!doctype html><html><head><title>Release notes</title></head>
  <body><footer>Powered by <a href="https://github.com/C4illin/ConvertX">ConvertX</a> v0.20.0</footer></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "convertx.rb")
plugin = Plugin.plugins.last
product_patterns = plugin.matches
                         .select { |match| match[:search] == "body" && match[:regexp] }
                         .flat_map { |match| match.values.grep(Regexp) }
version_patterns = plugin.matches
                         .select { |match| match[:search] == "body" && match[:version] }
                         .flat_map { |match| match.values.grep(Regexp) }

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "setup landing did not match" unless matched?(product_patterns, SETUP)
failures << "login landing did not match" unless matched?(product_patterns, LOGIN)
failures << "WEBROOT JSON landing did not match" unless matched?(product_patterns, JSON_SETUP)
failures << "title-only lookalike matched" if matched?(product_patterns, TITLE_ONLY)
failures << "manifest-only lookalike matched" if matched?(product_patterns, MANIFEST_ONLY)
failures << "unrelated lookalike matched" if matched?(product_patterns, UNRELATED)
failures << "footer-only lookalike matched" if matched?(product_patterns, FOOTER_ONLY)
if version_patterns.any? { |pattern| FOOTER_ONLY.match?(pattern) }
  failures << "footer-only lookalike extracted a version"
end

version = version_patterns.filter_map { |pattern| SETUP.match(pattern)&.[](1) }.first
failures << "release footer did not extract 0.20.0" unless version == "0.20.0"

if failures.empty?
  puts "ConvertX plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
