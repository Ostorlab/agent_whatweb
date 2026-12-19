# Behavioral check for the Monoscope plugin's product-specific markers.
#
# Usage: ruby plugin_monoscope_check.rb <plugins directory>
# Exits 1 if a genuine Monoscope response does not match or a lookalike does.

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

# Captured from the public Monoscope application (checked 2026-12-18). The
# asset hash is opaque and is not a release.
BUILD_HEADER = "/public/assets/web-components/dist/js/index.DqrSsEFn.js"

LOGIN_PAGE = <<~HTML
  <!doctype html>
  <html lang="en"><head>
  <title>Log in — Monoscope</title>
  <meta name="description" content="Monoscope — Log in — Monoscope">
  </head><body>
  <p>Log in to see what happened in production while you were away.</p>
  </body></html>
HTML

TITLE_LOOKALIKE = <<~HTML
  <!doctype html>
  <html lang="en"><head><title>Monoscope</title></head>
  <body>Monoscope documentation and a mention of the project.</body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html>
  <html lang="en"><head><title>Log in — Example</title></head>
  <body>Sign in to Example.</body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "monoscope.rb")
plugin = Plugin.plugins.last

# Mirror WhatWeb's precompile_regular_expressions: a match may declare :regexp
# (Regexp or String), :text (a body marker escaped into a regexp) or :string.
# Only the declared marker regexp is used; a future :version or other metadata
# regexp must not be matched against the fixtures.
def marker_pattern(match)
  regexp = match[:regexp]
  return regexp if regexp.is_a?(Regexp)
  return Regexp.new(regexp) if regexp.is_a?(String)
  return Regexp.new(Regexp.escape(match[:text])) if match.key?(:text)
  return Regexp.new(match[:string]) if match.key?(:string)

  nil
end

body_patterns = plugin.matches
                      .select { |match| match[:search].nil? || match[:search] == "body" }
                      .filter_map { |match| marker_pattern(match) }
header_matches = plugin.matches.select do |match|
  search = match[:search].to_s
  capture = search.match(/\Aheaders\[(.*)\]\z/)
  !capture.nil? && capture[1].casecmp("x-monoscope-build").zero?
end
header_patterns = header_matches.filter_map { |match| marker_pattern(match) }

def body_matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

def header_matched?(patterns, value)
  patterns.any? { |pattern| value.match?(pattern) }
end

failures = []
failures << "plugin name is not Monoscope" unless plugin.name == "Monoscope"
unless header_matches.any?
  failures << "Monoscope build header is not keyed on x-monoscope-build"
end
failures << "Monoscope build header did not match" unless header_matched?(header_patterns, BUILD_HEADER)
failures << "Monoscope login page did not match" unless body_matched?(body_patterns, LOGIN_PAGE)
failures << "title-only lookalike matched" if body_matched?(body_patterns, TITLE_LOOKALIKE)
failures << "other product login page matched" if body_matched?(body_patterns, OTHER_PRODUCT)
# The negative headers keep the product-specific prefix but change a later
# segment, or move the asset path after the host, so a regexp that loses the
# \A anchor would be caught here.
failures << "unrelated build header matched" if header_matched?(header_patterns, "/public/assets/other/index.js")
failures << "sibling asset path matched" if header_matched?(header_patterns, "/public/assets/web-components/other/index.js")
failures << "asset path after the host matched" if header_matched?(header_patterns, "https://monoscope.tech/public/assets/web-components/dist/js/index.js")

puts failures
exit(failures.empty? ? 0 : 1)
