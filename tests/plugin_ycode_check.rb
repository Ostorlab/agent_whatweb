# Behavioral check for the Ycode plugin's landing markers.
#
# Usage: ruby plugin_ycode_check.rb <plugins directory>
# Exits 1 if a real Ycode page does not match or a lookalike matches.

load File.join(File.dirname(__FILE__), "whatweb_plugin_stub.rb")

REAL_1422 = <<~HTML
  <!DOCTYPE html>
  <!-- Made in Ycode · ycode.com -->
  <html lang="en" dir="ltr"><head><meta charSet="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>Ycode</title><meta name="description" content="Built with Ycode"/>
  <meta name="generator" content="Ycode"/></head>
  <body><h1>Welcome to Ycode</h1></body></html>
HTML

REAL_PUBLISHED_SITE = <<~HTML
  <!DOCTYPE html>
  <!-- Made in Ycode · ycode.com -->
  <html><head><title>Acme</title>
  <meta name="description" content="Built with Ycode"/>
  <meta name="generator" content="Ycode"/></head><body>Acme</body></html>
HTML

GENERATOR_ONLY = <<~HTML
  <!doctype html><html><head><title>Acme</title>
  <meta content='Ycode 1.43.0' name="generator"></head><body>Acme</body></html>
HTML

GENERATOR_MULTILINE = <<~HTML
  <!doctype html><html><head><title>Acme</title>
  <meta
    name="generator"
    content="Ycode" /></head><body>Acme</body></html>
HTML

COMMENT_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Example</title></head>
  <body><!-- Made in Ycode · ycode.com --><p>demo</p></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Ycode</title></head>
  <body><h1>Ycode reviews</h1><p>An article about Ycode.</p></body></html>
HTML

ESCAPED_CODE_SAMPLE = <<~HTML
  <!doctype html><html><head><title>Ycode documentation</title></head>
  <body><pre>&lt;meta name="generator" content="Ycode"/&gt;</pre></body></html>
HTML

OTHER_GENERATOR = <<~HTML
  <!doctype html><html><head><title>My Blog</title>
  <meta name="generator" content="WordPress 6.9"/></head><body>hello</body></html>
HTML

BARE_WORD = <<~HTML
  <!doctype html><html><head><title>News</title></head>
  <body><p>Ycode raised a funding round today.</p></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_ycode_check.rb <plugins directory>"
load File.join(plugins_directory, "ycode.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Ycode" unless plugin.name == "Ycode"
abort "expected website https://ycode.com" unless plugin.website == "https://ycode.com"

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    next false if match[:url]

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

failures = []
failures << "1.42.2 landing did not match" unless page_matched?(plugin, REAL_1422)
failures << "published Ycode site did not match" unless page_matched?(plugin, REAL_PUBLISHED_SITE)
failures << "generator-only page did not match" unless page_matched?(plugin, GENERATOR_ONLY)
failures << "multiline generator meta did not match" unless page_matched?(plugin, GENERATOR_MULTILINE)
failures << "comment-only page did not match" unless page_matched?(plugin, COMMENT_ONLY)
failures << "title-only page matched" if page_matched?(plugin, TITLE_ONLY)
failures << "escaped code sample matched" if page_matched?(plugin, ESCAPED_CODE_SAMPLE)
failures << "other generator matched" if page_matched?(plugin, OTHER_GENERATOR)
failures << "bare product word matched" if page_matched?(plugin, BARE_WORD)

puts failures
exit(failures.empty? ? 0 : 1)
