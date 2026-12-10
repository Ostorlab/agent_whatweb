# Behavioral check for the Microsoft Exchange Server plugin's header matching.
#
# Usage: ruby plugin_microsoft_exchange_check.rb <plugins directory>
# Exits 1 if the canonical name or the X-OWA-Version match is missing, or if a
# non-canonical build value is accepted.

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
load File.join(plugins_directory, "microsoft_exchange.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "headers[x-owa-version]" }

GOOD = [
  "15.2.2562.17",
  "15.2.2562.58",
  "15.2.2956.4",
  "15.2.1748.55",
  "15.1.2507.39",
  " 15.2.2562.17 ",
].freeze

BAD = [
  "",
  "generic",
  "15.2.2562",
  "15.2.2562.17.1",
  "v15.2.2562.17",
  "15.2.2562.17, 15.2.2562.18",
  "15.2.2562.17 (foo)",
].freeze

failures = []
failures << "plugin name is not canonical" unless plugin.name == "Microsoft Exchange Server"
failures << "no X-OWA-Version header match" if match.nil?

if match
  regexp = match[:version]
  failures << "no version regexp" if regexp.nil?
  if regexp
    GOOD.each { |value| failures << "did not match #{value.inspect}" unless regexp.match?(value) }
    BAD.each { |value| failures << "matched #{value.inspect}" if regexp.match?(value) }
  end
end

puts failures
exit(failures.empty? ? 0 : 1)
