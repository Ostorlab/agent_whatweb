# Behavioral check for the Mycodo plugin's release-bearing landing match.
#
# Usage: ruby plugin_mycodo_check.rb <plugins directory>
# Exits 1 if a shipped Mycodo landing does not match, or a body-only mention or
# another product does.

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
load File.join(plugins_directory, "mycodo.rb")
plugin = Plugin.plugins.last
body_matches = plugin.matches.select { |candidate| candidate[:search] == "body" }
regexps = body_matches.map { |candidate| candidate[:regexp] }.compact
versions = body_matches.map { |candidate| candidate[:version] }.compact

failures = []
failures << "no body regexp match" if regexps.empty?
failures << "no body version match" if versions.empty?

meta = '<meta name="application-name" content="Mycodo 8.17.0">'
apple = '<meta name="apple-mobile-web-app-title" content="Mycodo 8.18.0">'
title = '<title>mycodo-host - Mycodo 8.17.0</title>'
body_only = '<title>Blog about Mycodo 8.17.0</title><p>Mycodo 8.17.0 review</p>'
other = '<meta name="application-name" content="Other Product 1.2.3"><title>host - Other</title><p>Mycodo 8.17.0 mentioned</p>'
generic = '<title>Some other dashboard</title>'

unless regexps.empty? || versions.empty?
  failures << "application-name meta did not match" unless regexps.any? { |regexp| regexp.match?(meta) }
  failures << "apple meta did not match" unless regexps.any? { |regexp| regexp.match?(apple) }
  failures << "title suffix did not match" unless regexps.any? { |regexp| regexp.match?(title) }
  failures << "body-only mention matched" if regexps.any? { |regexp| regexp.match?(body_only) }
  failures << "other product meta matched" if regexps.any? { |regexp| regexp.match?(other) }
  failures << "generic page matched" if regexps.any? { |regexp| regexp.match?(generic) }

  {
    "application-name" => [meta, "8.17.0"],
    "apple-mobile-web-app-title" => [apple, "8.18.0"],
    "title suffix" => [title, "8.17.0"],
  }.each do |label, (landing, expected)|
    match = versions.filter_map { |regexp| regexp.match(landing) }.first
    if match.nil?
      failures << "#{label} release not captured"
    elsif match[1] != expected
      failures << "#{label} captured #{match[1].inspect}, expected #{expected.inspect}"
    end
  end

  failures << "body-only mention captured a release" if versions.any? { |regexp| regexp.match(body_only) }
  failures << "other product captured a release" if versions.any? { |regexp| regexp.match(other) }
end

begin
  Plugin.new.instance_eval { websit "https://example.test" }
  failures << "misspelled DSL attribute was accepted"
rescue NoMethodError
  # expected: the stand-in rejects an unknown DSL attribute
end

puts failures
exit(failures.empty? ? 0 : 1)
