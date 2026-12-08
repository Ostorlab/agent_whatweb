# Behavioral check for the Apereo CAS plugin's login-page markers and release.
#
# Usage: ruby plugin_apereo_cas_check.rb <plugins directory>
# Exits 1 if a genuine CAS login page does not match, its release is missing, or
# a non-CAS page that merely mentions Apereo CAS matches.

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
load File.join(plugins_directory, "apereo_cas.rb")
plugin = Plugin.plugins.last
product_patterns = plugin.matches
                         .select { |match| match[:regexp].is_a?(Regexp) }
                         .map { |match| match[:regexp] }
version_patterns = plugin.matches
                         .select { |match| match[:version].is_a?(Regexp) }
                         .map { |match| match[:version] }

def product_matched?(patterns, body)
  patterns.any? { |pattern| body.match?(pattern) }
end

def version_of(patterns, body)
  patterns.each do |pattern|
    match = body.match(pattern)
    return match[1] unless match.nil?
  end
  nil
end

def cas_page(version)
  version_html = if version
                   "<code class=\"version\">#{version} 8/25/26, 5:24 PM</code>"
                 else
                   ""
                 end
  "<!DOCTYPE html><html><head>" \
    "<title>CAS - Central Authentication Service Login</title></head><body>" \
    "<form method=\"post\" id=\"fm1\" action=\"login\">" \
    "<input type=\"hidden\" name=\"execution\" value=\"e1s1\" /></form>" \
    "<footer id=\"casFooter\"><a href=\"https://github.com/apereo/cas\">Apereo CAS</a>" \
    "#{version_html}</footer></body></html>"
end

VULNERABLE_PAGE = cas_page("7.3.8.2")
FIXED_PAGE = cas_page("7.3.8.3")
HIDDEN_PAGE = cas_page(nil)
NON_CAS_PAGE = "<html><head><title>Internal portal</title></head><body>" \
               "We use Apereo CAS for single sign-on.</body></html>"
GENERIC_VERSION_PAGE = "<html><head>" \
                       "<title>CAS - Central Authentication Service Login</title>" \
                       "</head><body><code class=\"version\">1.2.3</code></body></html>"

REFERENCE_PAGE = '<html><title>SSO integration guide</title><body>' \
                 '<a href="https://github.com/apereo/cas">Apereo CAS</a>' \
                 '<code class="version">7.3.8.2</code></body></html>'
DETACHED_VERSION_PAGE = cas_page(nil).sub('</body>', '<code class="version">7.3.8.2</code></body>')
OTHER_FOOTER_VERSION_PAGE = cas_page(nil).sub('</body>', '<footer><code class="version">7.3.8.2</code></footer></body>')
QUALIFIED_VERSION_PAGE = cas_page("7.3.8.2-SNAPSHOT")
LONG_VERSION_PAGE = cas_page("7.3.8.2.1")
CUSTOM_TITLE_PAGE = cas_page('7.3.9').sub('CAS - Central Authentication Service Login', 'University sign-in')

failures = []
failures << "vulnerable page did not match" unless product_matched?(product_patterns, VULNERABLE_PAGE)
failures << "fixed page did not match" unless product_matched?(product_patterns, FIXED_PAGE)
failures << "hidden-version page did not match" unless product_matched?(product_patterns, HIDDEN_PAGE)
failures << "vulnerable release not extracted" unless version_of(version_patterns, VULNERABLE_PAGE) == "7.3.8.2"
failures << "fixed release not extracted" unless version_of(version_patterns, FIXED_PAGE) == "7.3.8.3"
failures << "hidden-version page extracted a release" unless version_of(version_patterns, HIDDEN_PAGE).nil?
if product_matched?(product_patterns, NON_CAS_PAGE)
  failures << "Apereo CAS body mention matched"
end
if version_of(version_patterns, GENERIC_VERSION_PAGE)
  failures << "generic version code extracted a CAS release"
end

failures << "qualified release was truncated" unless version_of(version_patterns, QUALIFIED_VERSION_PAGE).nil?
failures << "long release was truncated" unless version_of(version_patterns, LONG_VERSION_PAGE).nil?
failures << "reference link identified CAS" if product_matched?(product_patterns, REFERENCE_PAGE)
failures << "reference link extracted a CAS release" unless version_of(version_patterns, REFERENCE_PAGE).nil?
failures << "release outside CAS footer was extracted" unless version_of(version_patterns, DETACHED_VERSION_PAGE).nil?
failures << "release in another footer was extracted" unless version_of(version_patterns, OTHER_FOOTER_VERSION_PAGE).nil?
failures << "custom title lost CAS footer identity" unless product_matched?(product_patterns, CUSTOM_TITLE_PAGE)
failures << "custom title lost CAS footer release" unless version_of(version_patterns, CUSTOM_TITLE_PAGE) == '7.3.9'

if failures.empty?
  puts "Apereo CAS plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
