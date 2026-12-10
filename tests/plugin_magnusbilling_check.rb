# Behavioral check for the MagnusBilling plugin's landing markers.
#
# Usage: ruby plugin_magnusbilling_check.rb <plugins directory>
# Exits 1 if a genuine MagnusBilling index does not match, or a lookalike that
# only carries the title or a shared resource string matches.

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

plugins_directory = ARGV[0] or abort "usage: ruby plugin_magnusbilling_check.rb <plugins directory>"
load File.join(plugins_directory, "magnusbilling.rb")
plugin = Plugin.plugins.fetch(0)
regexps = plugin.matches.map { |match| Regexp.new(match[:regexp]) }

MAGNUS_730 = <<~HTML
  <!DOCTYPE HTML>
  <html manifest="cache.appcache">
  <head>
  <meta content="IE=edge" http-equiv="X-UA-Compatible"/>
  <meta charset="utf-8"/>
  <link href="resources/images/logo.ico" rel="shortcut icon" type="image/x-icon"/>
  <title>
      MagnusBilling
  </title>
  <script src="locale.js"></script>
  <script src="icons.js"></script>
  <script src="index.php"></script>
  <link href="resources/init.css" rel="stylesheet"/>
  </head>
  <body><div id="loading"><div class="loading-indicator"><span id="name-system"></span></div></div></body>
  </html>
HTML

MAGNUS_CURRENT = <<~HTML
  <!DOCTYPE HTML><html><head>
  <link href="resources/images/logo.ico" rel="shortcut icon"/>
  <title>MagnusBilling</title>
  <link href="resources/init.css" rel="stylesheet"/></head>
  <body><div id="loading"><span id="name-system"></span></div></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!DOCTYPE HTML><html><head><title>MagnusBilling</title></head>
  <body><h1>MagnusBilling documentation</h1></body></html>
HTML

RESOURCE_ONLY = <<~HTML
  <!DOCTYPE HTML><html><head><title>Generic console</title>
  <link href="resources/init.css" rel="stylesheet"/></head>
  <body><div id="app"></div></body></html>
HTML

MENTION = <<~HTML
  <!DOCTYPE HTML><html><head><title>VoIP tools review</title></head>
  <body><p>This article compares MagnusBilling with other billing platforms.</p>
  <link href="resources/init.css"/></body></html>
HTML

GENERIC_SPA = <<~HTML
  <!DOCTYPE HTML><html><head><title>Billing console</title>
  <link href="resources/app.css" rel="stylesheet"/></head>
  <body><div id="root"></div><script src="app.js"></script></body></html>
HTML

cases = {
  "MagnusBilling 7.3.0 index" => [MAGNUS_730, true],
  "current MagnusBilling index" => [MAGNUS_CURRENT, true],
  "title only" => [TITLE_ONLY, false],
  "shared resource string only" => [RESOURCE_ONLY, false],
  "article that mentions MagnusBilling" => [MENTION, false],
  "generic billing SPA" => [GENERIC_SPA, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = regexps.any? { |regexp| body.match?(regexp) }
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_magnusbilling_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
