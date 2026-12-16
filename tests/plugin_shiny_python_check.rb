# Behavioral checks for the Shiny for Python plugin's product markers.
#
# Usage: ruby plugin_shiny_python_check.rb <plugins directory>
# Exits 1 if a genuine Shiny for Python landing does not match or a lookalike
# does. When WHATWEB_BINARY is set, the same fixtures also run through the
# installed WhatWeb runtime (the agent_whatweb CI image does this).

class Plugin
  @plugins = []
  ALLOWED = %i[name authors version description website].freeze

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
    ALLOWED.include?(name) || name == :matches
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
      <script src="lib/shiny-1.10.0/shiny.min.js"></script>
    </head>
    <body><div id="app">fixture</div></body>
  </html>
HTML

ASSET_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>App</title>
  <script src="/static/lib/shiny-1.8.0/shiny.js"></script>
  </head><body>fixture</body></html>
HTML

SINGLE_QUOTED_ASSET = <<~HTML
  <!DOCTYPE html><html><head><title>App</title>
  <script src='lib/shiny-1.9.0/shiny.js'></script>
  </head><body>fixture</body></html>
HTML

UNQUOTED_ASSET = <<~HTML
  <!DOCTYPE html><html><head><title>App</title>
  <script src=lib/shiny-1.9.0/shiny.min.js></script>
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

PYSHINY_META = <<~HTML
  <!DOCTYPE html><html><head>
  <script type="application/html-dependencies">requirejs[2.3.6];pyshiny[1.0.0]</script>
  </head><body>fixture</body></html>
HTML

R_SHINY = <<~HTML
  <!DOCTYPE html><html><head>
  <script type="application/html-dependencies">jquery[3.6.0];shiny[1.7.4];bootstrap[3.4.1]</script>
  <script src="shared/shiny-1.7.4/shiny.min.js"></script>
  </head><body>fixture</body></html>
HTML

UNRELATED = <<~HTML
  <!DOCTYPE html><html><head><title>Dashboard</title></head>
  <body><div id="app">Unrelated application.</div></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "shiny_python.rb")
plugin = Plugin.plugins.last
product_patterns = plugin.matches
                         .select { |match| (match[:search].nil? || match[:search] == "body") && match[:regexp] }
                         .flat_map { |match| match.values.grep(Regexp) }
version_patterns = plugin.matches
                         .select { |match| (match[:search].nil? || match[:search] == "body") && match[:version] }
                         .flat_map { |match| match.values.grep(Regexp) }

def matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

# name => [body, expected product, expected version, expected HTTP status]
cases = {
  'real 1.9.0 landing' => [REAL_190, true, '1.9.0', 200],
  'real 1.10.0 landing' => [REAL_1100, true, '1.10.0', 200],
  'asset-only landing' => [ASSET_ONLY, true, '1.8.0', 200],
  'single-quoted asset landing' => [SINGLE_QUOTED_ASSET, true, '1.9.0', 200],
  'unquoted asset landing' => [UNQUOTED_ASSET, true, '1.9.0', 200],
  'plain Shiny mention' => [PLAIN, false, nil, 200],
  'jQuery-only manifest' => [JQUERY_META, false, nil, 200],
  'another package ending in shiny' => [PYSHINY_META, false, nil, 200],
  'prose asset path' => [PROSE, false, nil, 200],
  'R Shiny landing' => [R_SHINY, false, nil, 200],
  'unrelated page' => [UNRELATED, false, nil, 200],
}

failures = cases.filter_map do |name, (body, expected, _, _)|
  actual = matched?(product_patterns, body)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
cases.each do |name, (body, expected, expected_version, _)|
  next unless expected && expected_version

  version = version_patterns.filter_map { |pattern| body.match(pattern)&.[](1) }.first
  failures << "#{name}: expected release #{expected_version}, got #{version.inspect}" unless version == expected_version
end
if version_patterns.any? { |pattern| PROSE.match?(pattern) }
  failures << "prose asset path extracted a version"
end
if version_patterns.any? { |pattern| R_SHINY.match?(pattern) }
  failures << "R Shiny landing extracted a version"
end
abort failures.join("\n") unless failures.empty?
puts "Shiny for Python: all #{cases.size} marker cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Shiny for Python", "shiny_python.rb", cases, plugins_directory)
end
