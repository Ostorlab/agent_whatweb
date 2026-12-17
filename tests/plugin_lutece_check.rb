# Behavioral check for the Lutece plugin's landing markers.
#
# Usage: ruby plugin_lutece_check.rb <plugins directory>
# Exits 1 if a genuine Lutece landing does not match, a release is not
# extracted, or a lookalike matches.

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

  def authors(value = nil)
    @authors = value
  end

  def version(value = nil)
    @version = value
  end

  def description(value = nil)
    @description = value
  end

  def website(value = nil)
    @website = value
  end

  def method_missing(name, *_args, &_block)
    raise NoMethodError, "unknown plugin DSL method #{name}"
  end

  def respond_to_missing?(*_args)
    false
  end
end

plugins_directory = ARGV[0] or abort "usage: ruby plugin_lutece_check.rb <plugins directory>"
load File.join(plugins_directory, "lutece.rb")
plugin = Plugin.plugins.last

product_patterns = plugin.matches
                         .select { |match| match[:version].is_a?(Regexp) || match[:regexp].is_a?(Regexp) }
                         .flat_map { |match| [match[:version], match[:regexp]].compact }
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

# Reduced from the public Lutece 8.0.2 landing at https://lutece.paris.fr/
# (checked 2026-12-16). Release substitutions are synthetic.
LANDING = <<~HTML
  <!doctype html>
  <html lang="fr">
    <head>
      <meta charset="utf-8">
      <title>LUTECE Site Support - Home</title>
      <meta name="generator" content="LUTECE 8.0.2">
      <meta name="author" content="Mairie de Paris">
      <meta http-equiv="refresh" content="0;url=jsp/site/Portal.jsp?page=wiki">
    </head>
    <body>
      <script src="themes/skin/shared/js/util/lutece-actions.js"></script>
    </body>
  </html>
HTML
REVERSED = '<meta content="LUTECE 7.0.0" name="generator"><script src="themes/skin/shared/js/util/lutece-actions.js"></script>'
META_ONLY = '<meta name="generator" content="LUTECE 8.0.2">'
META_ONLY_REVERSED = '<meta content="LUTECE 7.0.0" name="generator">'
ASSET_ONLY = '<title>Portal</title><script src="themes/skin/shared/js/util/lutece-actions.js"></script>'
TITLE_ONLY = '<title>LUTECE Site Support - Home</title><p>Lutece documentation.</p>'
PROSE = '<title>Downloads</title><p>Built with the Lutece platform.</p>'
OTHER = '<meta name="generator" content="WordPress 6.8"><title>Blog</title>'
CLONE = '<meta name="generator" content="LUTECE-CLONE 9.9.9"><title>Lutece clone</title>'

cases = {
  'official 8.0.2 landing' => [LANDING, true, '8.0.2'],
  'synthetic 7.0.0 landing' => [LANDING.sub('8.0.2', '7.0.0'), true, '7.0.0'],
  'reversed attribute order' => [REVERSED, true, '7.0.0'],
  'meta-only landing' => [META_ONLY, true, '8.0.2'],
  'meta-only reversed landing' => [META_ONLY_REVERSED, true, '7.0.0'],
  'default theme asset only' => [ASSET_ONLY, true, nil],
  'title-only page' => [TITLE_ONLY, false, nil],
  'prose mention' => [PROSE, false, nil],
  'other CMS generator' => [OTHER, false, nil],
  'lutece-clone generator' => [CLONE, false, nil],
}

failures = cases.filter_map do |name, (body, expected_product, expected_version)|
  actual_product = product_matched?(product_patterns, body)
  actual_version = version_of(version_patterns, body)
  if actual_product != expected_product || actual_version != expected_version
    "#{name}: expected #{expected_product}/#{expected_version.inspect}, got #{actual_product}/#{actual_version.inspect}"
  end
end
abort failures.join("\n") unless failures.empty?
puts "lutece: all #{cases.length} marker/version cases passed"
