# Behavioral check for the ToolJet plugin's static shell markers.
#
# Usage: ruby plugin_tooljet_check.rb <plugins directory>
# Exits 1 if a genuine ToolJet shell does not match or a lookalike matches.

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

plugins_directory = ARGV[0] or abort "usage: ruby plugin_tooljet_check.rb <plugins directory>"
load File.join(plugins_directory, "tooljet.rb")
plugin = Plugin.plugins.last

patterns = plugin.matches
                 .select { |match| match[:search] == "body" && match[:regexp].is_a?(Regexp) }
                 .map { |match| match[:regexp] }

def matched?(patterns, body)
  patterns.any? { |pattern| body.match?(pattern) }
end

# Reduced from the real frontend/src/index.ejs template rendered by the
# ToolJet server for an on-premise build.
LANDING = <<~HTML
  <!DOCTYPE html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <title>Loading...</title>
      <link rel="icon" href="assets/images/logo.svg" sizes="any" type="image/svg+xml" />
      <script src="assets/libs/pyodide-0.23.2/pyodide.js"></script>
    </head>
    <body>
      <div id="app">
        <div id="app-loader" class="load"><div class="one"></div></div>
      </div>
    </body>
  </html>
HTML
TITLE_ONLY = '<title>Loading...</title><div id="app-loader"></div>'
PYODIDE_ONLY = '<title>Demo</title><script src="assets/libs/pyodide-0.23.2/pyodide.js"></script>'
LOGO_ONLY = '<title>Site</title><link rel="icon" href="assets/images/logo.svg" />'
SAME_MARKERS_OTHER_PRODUCT = <<~HTML
  <title>Loading...</title>
  <link rel="icon" href="assets/images/logo.svg" />
  <div id="app-loader"></div>
HTML
PYODIDE_AND_LOADER = '<title>Loading...</title><script src="assets/libs/pyodide-0.23.2/pyodide.js"></script><div id="app-loader"></div>'
PYODIDE_AND_LOGO = '<title>Loading...</title><script src="assets/libs/pyodide-0.23.2/pyodide.js"></script><link rel="icon" href="assets/images/logo.svg" />'

# Every lookahead in the plugin is pinned by a negative case below.
cases = {
  'on-premise shell' => [LANDING, true],
  'title and loader only' => [TITLE_ONLY, false],
  'Pyodide only' => [PYODIDE_ONLY, false],
  'logo only' => [LOGO_ONLY, false],
  'loader and logo without Pyodide' => [SAME_MARKERS_OTHER_PRODUCT, false],
  'Pyodide and loader without logo' => [PYODIDE_AND_LOADER, false],
  'Pyodide and logo without loader' => [PYODIDE_AND_LOGO, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = matched?(patterns, body)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
abort failures.join("\n") unless failures.empty?
puts "ToolJet: all #{cases.length} marker cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("ToolJet", "tooljet.rb", cases, plugins_directory)
end
