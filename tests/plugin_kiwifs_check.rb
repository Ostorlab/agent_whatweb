# Behavioral check for the KiwiFS plugin's landing markers.
#
# Usage: ruby plugin_kiwifs_check.rb <plugins directory>
# Exits 1 if a genuine KiwiFS landing does not match, or a lookalike does.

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

# The real 0.19.64 and 0.19.65 landings differ only in the hashed asset names.
VULNERABLE = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <title>KiwiFS</title>
      <script>
        (function () {
          const t = localStorage.getItem("kiwifs-theme");
          const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
          if (t === "dark" || (!t && prefersDark)) {
            document.documentElement.classList.add("dark");
          }
        })();
      </script>
      <script type="module" crossorigin src="/assets/index-D6DEoQtD.js"></script>
      <link rel="stylesheet" crossorigin href="/assets/index-ylosLyex.css">
    </head>
    <body>
      <div id="root"></div>
    </body>
  </html>
HTML

FIXED = VULNERABLE.sub("index-D6DEoQtD.js", "index-B7fFQz11.js")

TITLE_ONLY = "<!doctype html><html><head><title>KiwiFS</title></head><body>KiwiFS wiki.</body></html>"
KEY_ONLY = <<~HTML
  <!doctype html><html><head><title>Some knowledge base</title>
  <script>const t = localStorage.getItem("kiwifs-theme");</script>
  </head><body></body></html>
HTML
OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head><title>Other App</title>
  <script>const t = localStorage.getItem("other-theme");</script>
  </head><body>KiwiFS is mentioned in prose only.</body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_kiwifs_check.rb <plugins directory>"
load File.join(plugins_directory, "kiwifs.rb")

plugin = Plugin.plugins.fetch(0)
body_match = plugin.matches.find { |match| match[:search] == "body" }
abort "expected a body match" if body_match.nil?

body_regexp = Regexp.new(body_match[:regexp])

cases = {
  "real 0.19.64 landing" => [VULNERABLE, true],
  "real 0.19.65 landing" => [FIXED, true],
  "title-only page" => [TITLE_ONLY, false],
  "theme key without the title" => [KEY_ONLY, false],
  "other product mentioning KiwiFS" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(body_regexp).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_kiwifs_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("KiwiFS", "kiwifs.rb", cases, plugins_directory)
end
