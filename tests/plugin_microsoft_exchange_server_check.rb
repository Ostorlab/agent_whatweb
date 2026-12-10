# Behavioral check for the Microsoft Exchange Server plugin's X-OWA-Version
# build header.
#
# Usage: ruby plugin_microsoft_exchange_server_check.rb <plugins directory>
# Exits 1 if a documented Exchange build header does not match, its release is
# not extracted, or a lookalike that is not an unambiguous Exchange build
# matches.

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

plugins_directory = ARGV[0]
load File.join(plugins_directory, "microsoft_exchange_server.rb")
plugin = Plugin.plugins.last

def header_value(headers, match)
  header = match[:search].to_s[/headers\[(.+)\]/i, 1]
  return nil if header.nil?

  headers[header.downcase]
end

def product_matched?(matches, headers)
  matches.any? do |match|
    next false unless match[:regexp].is_a?(Regexp)

    value = header_value(headers, match)
    !value.nil? && value.match?(match[:regexp])
  end
end

def version_of(matches, headers)
  matches.each do |match|
    next unless match[:version].is_a?(Regexp)

    value = header_value(headers, match)
    next if value.nil?

    found = value.match(match[:version])
    return found[1] if found
  end
  nil
end

def headers_with(value)
  return {} if value.nil?

  { "x-owa-version" => value }
end

def check_product(matches, headers, expected_version, label, failures)
  unless product_matched?(matches, headers)
    failures << "#{label} did not match"
    return
  end
  return if expected_version.nil?

  actual = version_of(matches, headers)
  return if actual == expected_version

  failures << "#{label} version #{actual.inspect} != #{expected_version.inspect}"
end

failures = []

check_product(plugin.matches, headers_with("15.2.2562.57"), "15.2.2562.57", "affected Subscription Edition build", failures)
check_product(plugin.matches, headers_with("15.2.2562.58"), "15.2.2562.58", "fixed Subscription Edition build", failures)
check_product(plugin.matches, headers_with("15.2.1748.55"), "15.2.1748.55", "Exchange 2019 build", failures)
check_product(plugin.matches, headers_with("15.1.2507.6"), "15.1.2507.6", "Exchange 2016 build", failures)
check_product(plugin.matches, headers_with("15.0.1497.2"), "15.0.1497.2", "Exchange 2013 build", failures)
check_product(plugin.matches, headers_with(" 15.2.2562.58 "), "15.2.2562.58", "header with surrounding whitespace", failures)

[
  ["missing header", nil],
  ["foreign build", "1.2.3.4"],
  ["qualified build", "15.2.2562.57 (internal)"],
  ["folded duplicate", "15.2.2562.57, 15.2.2562.58"],
  ["three-part build", "15.2.2562"],
  ["Exchange 2010 outside the supported scope", "14.0.1497.2"],
  ["empty value", ""],
].each do |label, value|
  headers = headers_with(value)
  failures << "#{label} matched" if product_matched?(plugin.matches, headers)
  failures << "#{label} extracted a release" unless version_of(plugin.matches, headers).nil?
end

if failures.empty?
  puts "Microsoft Exchange Server plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
