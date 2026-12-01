# Changelog

All notable changes to this project will be documented in this file.

## [1.0.1]

## Feature

Added IP address (IPv4 + IPv6) detection support.

## [1.0.1]

## Fixed
Optimized keyword matching. If the text contained multiple white-spaces, or invisible zero-width characters, keyword matcher did not match correctly. The fix remove invisible zero-width characters and collapsing tabs, multi-spaces, etc. into a single space.

## [1.0.0]

Initial stable release
