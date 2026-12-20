# Behavioral check for the Blinko plugin's landing markers.
#
# Usage: ruby plugin_blinko_check.rb <plugins directory>
# Exits 1 if a genuine Blinko landing does not match or a lookalike matches.
# The metadata-pair cases also cover both marker orders and mismatched quotes.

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

plugins_directory = ARGV[0] or abort "usage: ruby plugin_blinko_check.rb <plugins directory>"
load File.join(plugins_directory, "blinko.rb")
plugin = Plugin.plugins.last

body_patterns = plugin.matches
                      .select { |match| match[:search] == "body" && match[:regexp].is_a?(Regexp) }
                      .map { |match| match[:regexp] }

def product_matched?(patterns, body)
  patterns.any? { |pattern| body.match?(pattern) }
end

# Reduced from the shipped app/index.html at blinko revision
# 178e4b3538a21823a50ac2481e653d56cb1ffa86.
LANDING = <<~HTML
  <!doctype html>
  <html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="application-name" content="Blinko" />
    <meta name="apple-mobile-web-app-title" content="Blinko" />
    <meta name="description" content="Blinko self-hosted personal note" />
    <title>Blinko</title>
  </head>
  <body><div id="root"></div></body>
  </html>
HTML

TITLE_ONLY = '<title>Blinko</title><p>Blinko is a note app.</p>'
META_ONLY = '<title>Notes</title><meta name="application-name" content="Blinko">'
DESCRIPTION_ONLY = '<title>Notes</title><meta name="description" content="Blinko self-hosted personal note">'
OTHER_TITLE = '<title>Blinko clone</title><meta name="application-name" content="Blinko">'
OTHER_DESCRIPTION = '<title>Blinko</title><meta name="description" content="A different note app">'
PROSE = '<title>Notes</title><p>We compared Blinko with other tools.</p>'
REBRANDED = <<~HTML
  <!doctype html>
  <html lang="en">
  <head>
    <meta name="application-name" content="Blinko" />
    <meta name="description" content="Blinko self-hosted personal note" />
    <title>Team Notes</title>
  </head>
  <body><div id="root"></div></body>
  </html>
HTML

cases = {
  'shipped landing' => [LANDING, true],
  'rebranded title with both product metadata markers' => [REBRANDED, true],
  'rebranded title with description before application-name' => ['<title>Team Notes</title><meta name="description" content="Blinko self-hosted personal note"><meta name="application-name" content="Blinko">', true],
  'rebranded title without the description marker' => ['<title>Team Notes</title><meta name="application-name" content="Blinko">', false],
  'rebranded title without the application-name marker' => ['<title>Team Notes</title><meta name="description" content="Blinko self-hosted personal note">', false],
  'metadata pair with mismatched application-name quotes' => [%q{<title>Team Notes</title><meta name="application-name' content="Blinko"><meta name="description" content="Blinko self-hosted personal note">}, false],
  'metadata pair with mismatched description quotes' => [%q{<title>Team Notes</title><meta name="application-name" content="Blinko"><meta name="description" content="Blinko self-hosted personal note'clone">}, false],
  'title before application-name' => ['<title>Blinko</title><meta name="application-name" content="Blinko">', true],
  'application-name before title' => ['<meta name="application-name" content="Blinko"><title>Blinko</title>', true],
  'title before description' => ['<title>Blinko</title><meta name="description" content="Blinko self-hosted personal note">', true],
  'description before title' => ['<meta name="description" content="Blinko self-hosted personal note"><title>Blinko</title>', true],
  'single-quoted multiline markers' => ["<title> BLINKO </title>\n<meta name='application-name'\ncontent='BLINKO'>", true],
  'application-name lookalike' => ['<title>Blinko</title><meta name="application-name" content="Blinko clone">', false],
  'description lookalike' => ['<title>Blinko</title><meta name="description" content="Blinko self-hosted personal note clone">', false],
  'mismatched application content quotes' => [%q{<title>Blinko</title><meta name="application-name" content="Blinko'clone">}, false],
  'mismatched application name quotes' => [%q{<meta name="application-name' content="Blinko"><title>Blinko</title>}, false],
  'mismatched description content quotes' => [%q{<meta name="description" content="Blinko self-hosted personal note'clone"><title>Blinko</title>}, false],
  'mismatched description name quotes' => [%q{<title>Blinko</title><meta name="description' content="Blinko self-hosted personal note">}, false],
  'independently paired attribute quotes' => [%q{<title>Blinko</title><meta name="application-name" content='Blinko'>}, true],
  'title-only page' => [TITLE_ONLY, false],
  'meta-only page' => [META_ONLY, false],
  'description-only page' => [DESCRIPTION_ONLY, false],
  'other-title page' => [OTHER_TITLE, false],
  'other-description page' => [OTHER_DESCRIPTION, false],
  'prose mention' => [PROSE, false],
}

failures = cases.filter_map do |name, (body, expected_product)|
  actual_product = product_matched?(body_patterns, body)
  "#{name}: expected #{expected_product}, got #{actual_product}" if actual_product != expected_product
end
abort failures.join("\n") unless failures.empty?
puts "blinko: all #{cases.length} marker cases passed"


if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Blinko", "blinko.rb", cases, plugins_directory)
end
