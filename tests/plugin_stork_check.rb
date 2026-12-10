# Behavioral check for the Stork plugin's product-specific markers.
#
# Usage: ruby plugin_stork_check.rb <plugins directory>
# Exits 1 if a genuine Stork landing does not match or a lookalike does.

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

STORK_260_LANDING = <<~HTML
  <!doctype html>
  <html lang="en" data-beasties-container>
      <head>
          <meta charset="utf-8">
          <title>Stork</title>
          <base href="/">
      </head>
      <body>
          <app-root></app-root>
      <link rel="modulepreload" href="chunk-TWUU5DWX.js"><script src="polyfills-JM43HSLT.js" type="module"></script><script src="main-NXCHDJXL.js" type="module"></script></body>
  </html>
HTML

STORK_243_LANDING = <<~HTML
  <!doctype html>
  <html lang="en" data-beasties-container>
      <head>
          <meta charset="utf-8">
          <title>Stork</title>
          <base href="/">
      </head>
      <body>
          <app-root></app-root>
      <link rel="modulepreload" href="chunk-M4APBGMA.js"><script src="polyfills-5FDKUQTZ.js" type="module"></script><script src="main-JYT5NB2Y.js" type="module"></script></body>
  </html>
HTML

TITLE_ONLY_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>Stork</title></head>
  <body>Stork documentation and a mention of the product name.</body></html>
HTML

ANGULAR_OTHER_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>Other dashboard</title></head><body>
  <app-root></app-root><script src="polyfills-ABCD1234.js" type="module"></script>
  <script src="main-WXYZ9876.js" type="module"></script></body></html>
HTML

TITLE_AND_APP_ONLY_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>Stork</title></head><body>
  <app-root></app-root><script src="/assets/app.js" type="module"></script></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "stork.rb")
plugin = Plugin.plugins.last
patterns = plugin.matches.flat_map { |match| match.values.grep(Regexp) }

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "2.6.0 landing did not match" unless matched?(patterns, STORK_260_LANDING)
failures << "2.4.3 landing did not match" unless matched?(patterns, STORK_243_LANDING)
if matched?(patterns, TITLE_ONLY_LOOKALIKE)
  failures << "title-only lookalike matched"
end
if matched?(patterns, ANGULAR_OTHER_LOOKALIKE)
  failures << "Angular other-product lookalike matched"
end
if matched?(patterns, TITLE_AND_APP_ONLY_LOOKALIKE)
  failures << "title plus generic app.js lookalike matched"
end

if failures.empty?
  puts "Stork plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
