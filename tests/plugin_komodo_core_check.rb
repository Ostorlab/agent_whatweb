# Behavioral check for the Komodo Core plugin's landing markers.
#
# Usage: ruby plugin_komodo_core_check.rb <plugins directory>
# Exits 1 if the shipped Komodo Core index document does not match, a
# lookalike landing matches, or an unknown DSL attribute is accepted.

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

plugins_directory = ARGV[0]
load File.join(plugins_directory, "komodo_core.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "body" }

failures = []
failures << "no body match" if match.nil?

REAL_INDEX = <<~HTML
  <!DOCTYPE html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1" />
      <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
      <link rel="shortcut icon" type="image/ico" href="/favicon.ico" />
      <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />
      <meta name="apple-mobile-web-app-title" content="Komodo" />
      <link rel="manifest" href="/manifest.json" />
      <title>Komodo</title>
      <script type="module" crossorigin src="/assets/index-DQPS6L49.js"></script>
    </head>
    <body>
      <div id="root"></div>
    </body>
  </html>
HTML

TITLE_ONLY = "<html><head><title>Komodo</title></head><body><div id=\"root\"></div></body></html>"
NO_MANIFEST = REAL_INDEX.sub(/^\s*<link rel="manifest" href="\/manifest\.json" \/>\n/, "")
NO_APPLE_TITLE = REAL_INDEX.sub(
  /^\s*<meta name="apple-mobile-web-app-title" content="Komodo" \/>\n/, ""
)
DASHBOARD_TITLE = REAL_INDEX.sub("<title>Komodo</title>", "<title>Komodo Dashboard</title>")
GENERIC_SPA = REAL_INDEX
              .sub("<title>Komodo</title>", "<title>Dashboard</title>")
              .sub('content="Komodo"', 'content="Dashboard"')
BODY_MENTION = "<html><head><title>Status</title></head><body>We use Komodo for deployments.</body></html>"

if match
  regexp = match[:regexp]
  failures << "no regexp" if regexp.nil?

  if regexp
    failures << "shipped index did not match" unless regexp.match?(REAL_INDEX)
    failures << "title-only page matched" if regexp.match?(TITLE_ONLY)
    failures << "page without manifest matched" if regexp.match?(NO_MANIFEST)
    failures << "page without apple title matched" if regexp.match?(NO_APPLE_TITLE)
    failures << "custom dashboard title matched" if regexp.match?(DASHBOARD_TITLE)
    failures << "generic SPA matched" if regexp.match?(GENERIC_SPA)
    failures << "body mention matched" if regexp.match?(BODY_MENTION)
    failures << "empty body matched" if regexp.match?("")
  end
end

begin
  Plugin.new.instance_eval { websit "https://example.test" }
  failures << "misspelled DSL attribute was accepted"
rescue NoMethodError
  # expected: the stand-in rejects an unknown DSL attribute
end

puts failures
exit(failures.empty? ? 0 : 1)
