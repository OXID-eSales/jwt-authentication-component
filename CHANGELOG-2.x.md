# Change Log for OXID eShop JWT Authentication Component

## v2.0.0 - Unreleased

### Added
- Support for PHP 8.5

### Changed
- Updated Symfony dependencies to ^8.2
- Updated PHPUnit to ^13.4

### Removed
- PHP 8.3 support
- `ApiUser::eraseCredentials()`, the password is removed in `ApiUser::__serialize()` instead
