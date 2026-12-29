package render

import "github.com/donislawdev/certdoctor/internal/core/report"

func trustStoreFrom(j *jsonTrustStore) *report.TrustStore {
	if j == nil {
		return nil
	}
	store := &report.TrustStore{
		Runtime:              j.Runtime,
		Instance:             j.Instance,
		Variant:              j.Variant,
		Architecture:         j.Architecture,
		StorePath:            j.StorePath,
		StoreForm:            report.StoreForm(j.StoreForm),
		Backend:              j.Backend,
		TrustAnchorCount:     j.TrustAnchorCount,
		TrustsPresentedChain: flag(j.TrustsPresentedChain),
		NotAssessed:          orEmpty(j.NotAssessed),
		SelectedBy:           copied(j.SelectedBy),
		TrustFailure:         report.TrustFailure(orEmpty(j.TrustFailure)),
		Fix:                  fixFrom(j.Fix),
	}
	if j.DefersTo != nil {
		store.DefersTo = &report.StoreRef{Runtime: j.DefersTo.Runtime, Instance: j.DefersTo.Instance}
	}
	if j.VerificationOff != nil {
		store.VerificationOff = &report.VerificationOff{Setting: j.VerificationOff.Setting, File: j.VerificationOff.File}
	}
	return store
}

// fixFrom reads a command back, and nil where the row carries none.
func fixFrom(j *jsonFix) *report.Fix {
	if j == nil {
		return nil
	}
	return &report.Fix{
		Command:           j.Command,
		Placeholders:      copied(j.Placeholders),
		RequiresElevation: j.RequiresElevation,
		Elevation:         orEmpty(j.Elevation),
		Caveat:            orEmpty(j.Caveat),
	}
}

func signingAuthorityFrom(j *jsonSigningAuthority) *report.SigningAuthority {
	if j == nil {
		return nil
	}
	authority := &report.SigningAuthority{
		Issuer:          j.Issuer,
		LeafFingerprint: j.LeafFingerprintSHA256,
		HeldBy:          report.AnchorHolding(j.HeldBy),
		TrustingStores:  copied(j.TrustingStores),
		RefusingStores:  copied(j.RefusingStores),
		Caveat:          j.Caveat,
	}
	if j.Inspection != nil {
		authority.Inspection = &report.Inspection{
			Product: j.Inspection.Product, MatchedAttribute: j.Inspection.MatchedAttribute,
		}
	}
	return authority
}
