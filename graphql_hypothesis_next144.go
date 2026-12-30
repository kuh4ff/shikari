package main

// GraphQL field-level hypothesis (NEXT144 sub-hisaab a):
// field+arg preserve ke baad har field.arg apni claim
// rakhta hai -- Param "field.arg", field-level Param
// "field", Endpoint "POST <asal path>". Hypothesis banna
// probe nahi hai: QUERY probe approve graphql, MUTATION
// probe approve write+graphql, BOLA pair sirf own
// test-a/test-b. Secret-class arg hypothesis 0. Deprecated
// claim me named, score boost chup 0. Input-object andar
// ke field invisible -- named baki, chup nahi.

import (
	"fmt"
	"strings"

	"shikari/core/paramroute"
	"shikari/core/planner"
	"shikari/discovery"
)

func gqlNamedType(t string) string {
	return strings.Trim(t, "[]!")
}

func gqlPayVerb(field string) bool {
	lower := strings.ToLower(field)
	for _, v := range []string{"pay", "transfer", "checkout", "refund"} {
		if strings.Contains(lower, v) {
			return true
		}
	}
	return false
}

func gqlSensitiveMutation(field string) bool {
	lower := strings.ToLower(field)
	for _, v := range []string{"delete", "updaterole", "admin", "grant"} {
		if strings.Contains(lower, v) {
			return true
		}
	}
	return false
}

func gqlPrivilegedArg(name string) bool {
	lower := strings.ToLower(name)
	for _, v := range []string{"role", "admin", "privileg", "permission"} {
		if strings.Contains(lower, v) {
			return true
		}
	}
	return false
}

// generateGraphQLFieldHypotheses design §1.3 table poori
// chalata hai. Returns bane hypothesis ki gin-ti (generic
// suppress faisla caller ka hai).
func generateGraphQLFieldHypotheses(ep discovery.Endpoint, endpoint, path string,
	wajah func(string) (int, []string, string),
	add func(planner.Hypothesis)) int {
	made := 0
	for _, f := range ep.GraphQLFields {
		dep := ""
		if f.Deprecated {
			dep = "; deprecated field named (purana field auth bhoolne ki jagah, score boost 0)"
		}
		approve := "QUERY probe approve graphql bina ran 0 named"
		if f.Kind == "MUTATION" {
			approve = "MUTATION probe approve write+graphql bina ran 0 named"
		}
		// Field-level sensitive mutation (BFLA), arg shart
		// bina.
		if f.Kind == "MUTATION" && gqlSensitiveMutation(f.Name) {
			score, reasons, suffix := wajah(f.Name)
			add(planner.Hypothesis{
				ID:       planner.HypothesisID(endpoint, planner.ClassAPISurface, f.Name),
				Endpoint: endpoint, Class: planner.ClassAPISurface, Param: f.Name,
				Claim: fmt.Sprintf("GraphQL MUTATION field %q (source %s) on %s sensitive naam hai: own low-privilege session BFLA se chala sakta hai -- rank wajah: api-surface payoff 4, field-level claim, %s%s%s",
					f.Name, f.Source, endpoint, approve, dep, suffix),
				Falsification: "own low-privilege session denied while owner control succeeds, two signals + benign control; hypothesis banna probe nahi",
				PayoffRank:    planner.PayoffAPISurface, Engine: planner.EngineR8,
				ProfileScore: score, ProfileReasons: reasons,
			})
			made++
		}
		for _, a := range f.Args {
			param := f.Name + "." + a.Name
			named := gqlNamedType(a.Type)
			route := paramroute.Classify(paramroute.Input{
				Name: a.Name, Location: "graphql-arg", Path: path, Type: named,
			})
			if route.Class == paramroute.ClassSecret {
				continue // secret-class arg hypothesis 0, spray nahi
			}
			score, reasons, suffix := wajah(param)
			base := fmt.Sprintf("GraphQL %s field %q arg %q type %q (source %s, paramroute %s) on %s",
				f.Kind, f.Name, a.Name, a.Type, f.Source, route.Class, endpoint)
			switch {
			case route.Class == paramroute.ClassGraphQL || route.Class == paramroute.ClassObjectID || named == "ID":
				kindWord := "BOLA swap matrix"
				if f.Kind == "MUTATION" {
					kindWord = "write-BOLA (dusre ke object par mutation)"
				}
				add(planner.Hypothesis{
					ID:       planner.HypothesisID(endpoint, planner.ClassAuthz, param),
					Endpoint: endpoint, Class: planner.ClassAuthz, Param: param,
					Claim: fmt.Sprintf("%s: object-id arg par %s -- own test-b test-a ka object %s, rank wajah: authz payoff 1, %s%s%s",
						base, kindWord, map[bool]string{true: "badal sakta hai", false: "padh sakta hai"}[f.Kind == "MUTATION"], approve, dep, suffix),
					Falsification: "test-b and anon both denied while test-a owner control succeeds, two signals + benign control (swap matrix, own test-a/test-b pair hi)",
					PayoffRank:    planner.PayoffAuthz, Engine: planner.EngineR2,
					ProfileScore: score, ProfileReasons: reasons, Families: route.Families,
				})
				made++
			case route.Class == paramroute.ClassURLLike || route.Class == paramroute.ClassRedirect:
				add(planner.Hypothesis{
					ID:       planner.HypothesisID(endpoint, planner.ClassInjection, param),
					Endpoint: endpoint, Class: planner.ClassInjection, Param: param,
					Claim: fmt.Sprintf("%s: url/redirect arg se server-fetch/redirect -- rank wajah: injection payoff 2, %s%s%s",
						base, approve, dep, suffix),
					Falsification: "marker-fetch cell proven-clean against answering benign control, no OAST callback, no off-scope redirect (NEXT140 cell par falsify hoga, tab tak still-open named)",
					PayoffRank:    planner.PayoffInjection, Engine: planner.EngineR4,
					ProfileScore: score, ProfileReasons: reasons, Families: route.Families,
				})
				made++
			case f.Kind == "MUTATION" && route.Class == paramroute.ClassAmount && gqlPayVerb(f.Name):
				add(planner.Hypothesis{
					ID:       planner.HypothesisID(endpoint, planner.ClassLogic, param),
					Endpoint: endpoint, Class: planner.ClassLogic, Param: param,
					Claim: fmt.Sprintf("%s: amount arg + pay-verb field, amount invariant mutation se toote -- rank wajah: logic payoff 3, combo:amount+pay-verb+mutation, %s%s%s",
						base, approve, dep, suffix),
					Falsification: "own-object manipulated amount rejected or invariant holds with before/after state recorded, benign control succeeds",
					PayoffRank:    planner.PayoffLogic, Engine: planner.EngineR3,
					ProfileScore: score, ProfileReasons: reasons, Families: route.Families,
				})
				made++
			case f.Kind == "MUTATION" && gqlPrivilegedArg(a.Name):
				add(planner.Hypothesis{
					ID:       planner.HypothesisID(endpoint, planner.ClassAPISurface, param),
					Endpoint: endpoint, Class: planner.ClassAPISurface, Param: param,
					Claim: fmt.Sprintf("%s: role/admin/enum-privileged arg mass-assignment field ke andar -- rank wajah: api-surface payoff 4, %s%s%s",
						base, approve, dep, suffix),
					Falsification: "extra-field persistence cell clean on own low-privilege session, benign control succeeds; input-object andar ke field invisible named baki",
					PayoffRank:    planner.PayoffAPISurface, Engine: planner.EngineR8,
					ProfileScore: score, ProfileReasons: reasons, Families: route.Families,
				})
				made++
			case route.Class == paramroute.ClassSearchText || named == "String":
				add(planner.Hypothesis{
					ID:       planner.HypothesisID(endpoint, planner.ClassInjection, param),
					Endpoint: endpoint, Class: planner.ClassInjection, Param: param,
					Claim: fmt.Sprintf("%s: search-text/String arg injectable ho sakta hai -- trap named: GraphQL variables aksar parameterized hote hain, string-concat resolver hi asal shart hai, rank wajah: injection payoff 2, %s%s%s",
						base, approve, dep, suffix),
					Falsification: "deep cell proven-clean against answering benign control (NEXT140 cell par falsify hoga, tab tak still-open named); trap wajah rank me named",
					PayoffRank:    planner.PayoffInjection, Engine: planner.EngineR4,
					ProfileScore: score, ProfileReasons: reasons, Families: route.Families,
				})
				made++
			}
		}
	}
	return made
}
