# Behavioral check for the LANserve plugin's landing markers.
#
# Usage: ruby plugin_lanserve_check.rb <plugins directory>
# Exits 1 if a genuine LANserve landing does not match or a lookalike matches.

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

plugins_directory = ARGV[0] or abort "usage: ruby plugin_lanserve_check.rb <plugins directory>"
load File.join(plugins_directory, "lanserve.rb")
plugin = Plugin.plugins.last

patterns = plugin.matches
                 .select { |match| match[:search] == "body" && match[:regexp].is_a?(Regexp) }
                 .map { |match| match[:regexp] }

def matched?(patterns, body)
  patterns.any? { |pattern| body.match?(pattern) }
end

# Reduced from the real v1.0.2 and v1.0.3 landings; both carry the same
# product markers, because the landing does not expose the release.
LANDING = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <title>LANserve</title>
      <link rel="stylesheet" href="/_static/style.css" />
    </head>
    <body><h1 class="brand-title">LANserve</h1></body>
  </html>
HTML
TITLE_ONLY = '<title>LANserve</title><p>LANserve is a file server.</p>'
BRAND_ONLY = '<title>File server</title><h1 class="brand-title">LANserve</h1>'
PROSE = '<title>Downloads</title><p>Built with LANserve-style tooling.</p>'
OTHER = '<title>LANserve-clone</title><h1 class="brand-title">LANserve</h1>'

cases = {
  '1.0.2 landing' => [LANDING, true],
  '1.0.3 landing' => [LANDING, true],
  'title-only page' => [TITLE_ONLY, false],
  'brand-only page' => [BRAND_ONLY, false],
  'prose mention' => [PROSE, false],
  'clone page' => [OTHER, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = matched?(patterns, body)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
abort failures.join("\n") unless failures.empty?
puts "LANserve: all #{cases.length} marker cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("LANserve", "lanserve.rb", cases, plugins_directory)
end
