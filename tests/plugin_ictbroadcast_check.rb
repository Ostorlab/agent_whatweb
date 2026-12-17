# Behavioral check for the ICTBroadcast plugin's product-specific marker.
#
# Usage: ruby plugin_ictbroadcast_check.rb <plugins directory>
# Exits 1 if a genuine ICTBroadcast login landing does not match or a lookalike
# that only names the product matches.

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

  %i[
    aggressive authors description dorks matches name passive version website
  ].each do |attribute|
    define_method(attribute) do |value = nil|
      instance_variable_set("@#{attribute}", value) unless value.nil?
      instance_variable_get("@#{attribute}")
    end

    define_method("#{attribute}=") do |value|
      instance_variable_set("@#{attribute}", value)
    end
  end
end

ROOT_LANDING = <<~HTML
  <!doctype html>
  <html lang="en"><head>
  <meta charset="utf-8" />
  <title>ICTBroadcast[User :: Login]</title>
  </head><body></body></html>
HTML

SPACED_LANDING = <<~HTML
  <!doctype html>
  <html lang="en"><head>
  <meta charset="utf-8" />
  <title>ICT Broadcast[User :: Login]</title>
  </head><body></body></html>
HTML

MARKETING_LOOKALIKE = <<~HTML
  <!doctype html>
  <html lang="en"><head>
  <meta charset="utf-8" />
  <title>ICTBroadcast - AI Predictive Dialer Call Center Software</title>
  </head><body>ICTBroadcast marketing page.</body></html>
HTML

UNRELATED_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>Some other product</title></head><body></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "ictbroadcast.rb")

if Plugin.plugins.empty?
  warn "FAIL: ictbroadcast.rb did not register a plugin"
  exit 1
end

plugin = Plugin.plugins.first
matches = plugin.matches || []
regexps = matches.filter_map do |match|
  next unless match.is_a?(Hash)
  next unless match[:search].nil? || match[:search] == "body"
  next unless match.key?(:regexp) && !match[:regexp].nil?

  match[:regexp]
end
if regexps.empty?
  warn "FAIL: ICTBroadcast plugin has no nil/body :regexp match entry"
  exit 1
end

def assert_match(regexp, text, label)
  return if regexp.match?(text)

  warn "FAIL: #{label} did not match"
  exit 1
end

def assert_no_match(regexp, text, label)
  return unless regexp.match?(text)

  warn "FAIL: #{label} matched"
  exit 1
end

[
  [ROOT_LANDING, "root landing"],
  [SPACED_LANDING, "spaced landing"],
].each do |text, label|
  regexps.each_with_index do |regexp, index|
    assert_match(regexp, text, "#{label} (regexp #{index})")
  end
end

[
  [MARKETING_LOOKALIKE, "marketing lookalike"],
  [UNRELATED_LOOKALIKE, "unrelated lookalike"],
].each do |text, label|
  regexps.each_with_index do |regexp, index|
    assert_no_match(regexp, text, "#{label} (regexp #{index})")
  end
end

puts "ICTBroadcast plugin check passed"
