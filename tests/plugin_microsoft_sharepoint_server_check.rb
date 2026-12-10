# Behavioral check for the Microsoft SharePoint Server plugin's header matching.
#
# Usage: ruby plugin_microsoft_sharepoint_server_check.rb <plugins directory>
# Exits 1 if the canonical name or the MicrosoftSharePointTeamServices match is
# missing, or if a non-canonical build value is accepted.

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
load File.join(plugins_directory, "microsoft_sharepoint_server.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find do |candidate|
  candidate[:search] == "headers[microsoftsharepointteamservices]"
end

GOOD = [
  "16.0.0.19725",
  "16.0.0.20326",
  "16.0.20326.20440",
  "16.0.0.10337",
  "15.0.0.5513",
  "12.0.0.6219",
].freeze

BAD = [
  "",
  "generic",
  "16.0",
  "16.0.0.19725.1",
  "v16.0.0.19725",
  "16.0.0.19725, 16.0.0.20326",
  "16.0.0.19725 (foo)",
].freeze

failures = []
failures << "plugin name is not canonical" unless plugin.name == "Microsoft SharePoint Server"
failures << "no MicrosoftSharePointTeamServices header match" if match.nil?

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
