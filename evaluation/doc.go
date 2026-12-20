// Package evaluation measures how well PrismWAF detects attacks and how
// often it blocks legitimate input, with each engine.
//
// The payloads are in testdata: attacks/*.txt by attack type and
// benign/*.txt by kind of input. Each value is sent through the prismwaf
// middleware in a query parameter, a form field and a JSON field (Log4Shell
// also in User-Agent, XXE as an XML body), and counted as blocked if the
// middleware does not pass it to the application.
//
//	go test ./evaluation/                                  # check the results
//	PRISMWAF_EVAL_REPORT=../docs/detection-results.md go test -run TestReport ./evaluation/
//
// See docs/security-testing.md for the method and the results.
package evaluation
