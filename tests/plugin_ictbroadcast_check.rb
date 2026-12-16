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

regexp = Plugin.plugins.first.matches.first[:regexp]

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

assert_match(regexp, ROOT_LANDING, "root landing")
assert_match(regexp, SPACED_LANDING, "spaced landing")
assert_no_match(regexp, MARKETING_LOOKALIKE, "marketing lookalike")
assert_no_match(regexp, UNRELATED_LOOKALIKE, "unrelated lookalike")
puts "ICTBroadcast plugin check passed"
