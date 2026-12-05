# Behavioral check for the ChronoFrame plugin's product-specific marker.
#
# Usage: ruby plugin_chronoframe_check.rb <plugins directory>
# Exits 1 if a genuine ChronoFrame landing does not match or a lookalike does.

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

ONBOARDING_LANDING = <<~HTML
  <!doctype html>
  <html lang="en"><head>
  <meta charset="utf-8">
  <meta property="og:site_name" content="ChronoFrame">
  <title>ChronoFrame</title>
  <script type="application/json" id="__NUXT_DATA__">[{"i18n":{"cookieKey":"chronoframe-locale","fallbackLocale":"en"}}]</script>
  </head><body><div id="__nuxt"></div></body></html>
HTML

LOGIN_LANDING = <<~HTML
  <!doctype html>
  <html lang="en"><head>
  <meta charset="utf-8">
  <title>My Gallery</title>
  <script>window.__NUXT__={i18n:{cookieKey:"chronoframe-locale",useCookie:false}}</script>
  </head><body><div id="__nuxt"></div></body></html>
HTML

TITLE_ONLY_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>ChronoFrame</title></head>
  <body>ChronoFrame documentation and a mention of the product name.</body></html>
HTML

OTHER_LOCALE_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>Other Gallery</title></head>
  <body><script>window.__NUXT__={i18n:{cookieKey:"other-locale"}}</script></body></html>
HTML

GENERIC_NUXT_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>My Nuxt Site</title></head>
  <body><div id="__nuxt"></div></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "chronoframe.rb")
plugin = Plugin.plugins.last
body_patterns = plugin.matches
                       .select { |match| match[:search] == "body" }
                       .flat_map { |match| match.values.grep(Regexp) }

def body_matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "onboarding landing did not match" unless body_matched?(body_patterns, ONBOARDING_LANDING)
failures << "renamed login landing did not match" unless body_matched?(body_patterns, LOGIN_LANDING)
if body_matched?(body_patterns, TITLE_ONLY_LOOKALIKE)
  failures << "title-only lookalike matched"
end
if body_matched?(body_patterns, OTHER_LOCALE_LOOKALIKE)
  failures << "other-locale lookalike matched"
end
if body_matched?(body_patterns, GENERIC_NUXT_LOOKALIKE)
  failures << "generic Nuxt lookalike matched"
end

if failures.empty?
  puts "ChronoFrame plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
