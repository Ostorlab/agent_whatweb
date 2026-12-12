# Behavioral check for the goshs plugin's landing markers.
#
# Usage: ruby plugin_goshs_check.rb <plugins directory>
# Exits 1 if a genuine goshs landing does not match, a release is not
# extracted, or a lookalike matches.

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

plugins_directory = ARGV[0] or abort "usage: ruby plugin_goshs_check.rb <plugins directory>"
load File.join(plugins_directory, "goshs.rb")
plugin = Plugin.plugins.last

body_patterns = plugin.matches
                      .select { |match| match[:search] == "body" && match[:regexp].is_a?(Regexp) }
                      .map { |match| match[:regexp] }
version_patterns = plugin.matches
                         .select { |match| match[:search] == "body" && match[:version].is_a?(Regexp) }
                         .map { |match| match[:version] }

def product_matched?(patterns, body)
  patterns.any? { |pattern| body.match?(pattern) }
end

def version_of(patterns, body)
  patterns.each do |pattern|
    match = body.match(pattern)
    return match[1] unless match.nil?
  end
  nil
end

VULNERABLE = <<~HTML
  <!DOCTYPE html>
  <html lang="en">
    <head>
      <meta charset="utf-8" />
      <title>goshs v2.1.9 — /</title>
    </head>
    <body>
      <a id="goshs-logo" href="/"><img id="goshs-logo" alt="goshs-logo" src="/static/img/logo.svg" /></a>
      goshs<span class="slash">/</span>
    </body>
  </html>
HTML

FIXED = VULNERABLE.sub("v2.1.9", "v2.2.0")
TITLE_ONLY = "<!doctype html><html><head><title>goshs v2.1.9 — /</title></head><body>goshs is a Go file server.</body></html>"
LOGO_ONLY = "<!doctype html><html><head><title>File server</title></head><body><img id=\"goshs-logo\" /></body></html>"
PROSE = "<!doctype html><html><head><title>Downloads</title></head><body>Built with goshs-logo docs and the goshs project.</body></html>"
OTHER = "<!doctype html><html><head><title>goshs-clone v9.9.9 — /</title></head><body><img id=\"goshs-logo\" /></body></html>"

failures = []
failures << "vulnerable landing did not match" unless product_matched?(body_patterns, VULNERABLE)
failures << "fixed landing did not match" unless product_matched?(body_patterns, FIXED)
failures << "v2.1.9 version not extracted" unless version_of(version_patterns, VULNERABLE) == "2.1.9"
failures << "v2.2.0 version not extracted" unless version_of(version_patterns, FIXED) == "2.2.0"
failures << "title-only page matched" if product_matched?(body_patterns, TITLE_ONLY)
failures << "logo-only page matched" if product_matched?(body_patterns, LOGO_ONLY)
failures << "prose mention matched" if product_matched?(body_patterns, PROSE)
failures << "goshs-clone title matched" if product_matched?(body_patterns, OTHER)

if failures.empty?
  puts "goshs plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
