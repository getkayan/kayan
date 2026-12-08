// Package integration holds tests that span modules: behaviour that only
// exists when several Kayan stores share one database. It is never imported
// and never released; it exists so that no library module has to depend on
// another just to test them together.
package integration
