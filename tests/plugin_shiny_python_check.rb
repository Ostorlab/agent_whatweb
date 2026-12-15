# Behavioral check for the Shiny for Python plugin's product-specific markers.
#
# Usage: ruby plugin_shiny_python_check.rb <plugins directory>
# Exits 1 if a genuine Shiny for Python landing does not match or a lookalike
# does.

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

REAL_190 = <<~HTML
  <!DOCTYPE html>
  <html>
    <head>
      <meta charset="utf-8"/>
      <script type="application/html-dependencies">requirejs[2.3.6];jquery[3.6.0];shiny[1.9.0];shiny-busy-indicators[1.9.0];shiny-devmode[1.9.0];bootstrap[5.3.8]</script>
      <script src="lib/requirejs-2.3.6/require.min.js"></script>
      <script src="lib/jquery-3.6.0/jquery-3.6.0.min.js"></script>
      <script src="lib/shiny-1.9.0/shiny.js"></script>
      <script>window.__SHINY_DEV_MODE__ = true;</script>
    </head>
    <body><div id="app">fixture</div></body>
  </html>
HTML

REAL_1100 = <<~HTML
  <!DOCTYPE html>
  <html>
    <head>
      <meta charset="utf-8"/>
      <script type="application/html-dependencies">requirejs[2.3.6];jquery[3.6.0];shiny[1.10.0];shiny-busy-indicators[1.10.0];bootstrap[5.3.8]</script>
      <script src="lib/shiny-1.10.0/shiny.js"></script>
    </head>
    <body><div id="app">fixture</div></body>
  </html>
HTML

ASSET_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>App</title>
  <script src="/static/lib/shiny-1.8.0/shiny.js"></script>
  </head><body>fixture</body></html>
HTML

PLAIN = <<~HTML
  <!DOCTYPE html><html><head><title>Shiny documentation</title></head>
  <body><p>Shiny is a framework for building interactive web applications.</p></body></html>
HTML

JQUERY_META = <<~HTML
  <!DOCTYPE html><html><head>
  <script type="application/html-dependencies">requirejs[2.3.6];jquery[3.6.0];bootstrap[5.3.8]</script>
  </head><body>fixture</body></html>
HTML

PROSE = <<~HTML
  <!DOCTYPE html><html><head><title>Release notes</title></head>
  <body><p>Load the file <code>lib/shiny-1.9.0/shiny.js</code> from the build.</p></body></html>
HTML

UNRELATED = <<~HTML
  <!DOCTYPE html><html><head><title>Dashboard</title></head>
  <body><div id="app">Unrelated application.</div></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "shiny_python.rb")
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
failures << "1.9.0 landing did not match" unless matched?(product_patterns, REAL_190)
failures << "1.10.0 landing did not match" unless matched?(product_patterns, REAL_1100)
failures << "asset-only landing did not match" unless matched?(product_patterns, ASSET_ONLY)
failures << "plain mention matched" if matched?(product_patterns, PLAIN)
failures << "jQuery-only manifest matched" if matched?(product_patterns, JQUERY_META)
failures << "prose asset path matched" if matched?(product_patterns, PROSE)
failures << "unrelated page matched" if matched?(product_patterns, UNRELATED)

version_190 = version_patterns.filter_map { |pattern| REAL_190.match(pattern)&.[](1) }.first
version_1100 = version_patterns.filter_map { |pattern| REAL_1100.match(pattern)&.[](1) }.first
version_asset = version_patterns.filter_map { |pattern| ASSET_ONLY.match(pattern)&.[](1) }.first
failures << "1.9.0 landing did not extract 1.9.0" unless version_190 == "1.9.0"
failures << "1.10.0 landing did not extract 1.10.0" unless version_1100 == "1.10.0"
failures << "asset-only landing did not extract 1.8.0" unless version_asset == "1.8.0"
if version_patterns.any? { |pattern| PROSE.match?(pattern) }
  failures << "prose lookalike extracted a version"
end

if failures.empty?
  puts "Shiny for Python plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
