##
# This file is part of WhatWeb and may be subject to
# redistribution and commercial restrictions. Please see the WhatWeb
# web site for more information on licensing and terms of use.
# https://morningstarsecurity.com/research/whatweb
##
Plugin.define do
name "Lutece"
authors [
  "Ostorlab",
]
version "0.1"
description "Lutece is an open-source Java content management and web application platform developed by the City of Paris. Its default theme serves the shared lutece-actions.js asset and the rendered pages carry a LUTECE generator meta tag."
website "https://lutece.paris.fr/"

matches [

# Meta generator with release
{ :version=>/<meta[^>]+name=["']generator["'][^>]+content=["']LUTECE\s+([\d.]+)["']/i },

# Default theme asset
{ :regexp=>/themes\/skin\/shared\/js\/util\/lutece-actions\.js/i },

# Reversed attribute order generator
{ :version=>/<meta[^>]+content=["']LUTECE\s+([\d.]+)["'][^>]+name=["']generator["']/i },

]

end
