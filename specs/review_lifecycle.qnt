// covered_files: src/shadow_stack/review_fsm.py, src/shadow_stack/attest.py
// last_checked_digest: 54cb5cbc368ad168129f8602b82da133c63edef4b1c773cda83b5e436b8ac3b2
// quint run --invariant=inv --max-samples=300 --max-steps=10 specs/review_lifecycle.qnt
// Tooling slice: clean independent approvals, repeated or distinct P2 modules, park.
module review_lifecycle {
  var s: {phase:str, budget:int, previous:int, fixes:int, streak:int, priorStreak:int, file:str, count:int, ci:bool, event:str, p2:int, alert:bool}
  action init = s' = {phase:"AWAITING_REVIEW", budget:18, previous:19, fixes:0, streak:0, priorStreak:0, file:"", count:0, ci:false, event:"init", p2:0, alert:false}
  action step = {
    val n = {...s, previous:s.budget, budget:s.budget-1, priorStreak:s.streak}
    all {
      s.budget > 1,
      not(Set("MERGED","PARKED_ON_HUMAN").contains(s.phase)),
      any {
        all {s.phase=="AWAITING_REVIEW", s.count==0,
          nondet f = Set("a","b").oneOf()
          val streak = if (s.file==f) s.streak+1 else 1
          s' = {...n, event:"p2", file:f, streak:streak, count:1, p2:1, phase:if (s.fixes>=1 or streak>=2) "REWRITE_REQUIRED" else "FIX_REQUIRED"}
        },
        all {s.phase=="FIX_REQUIRED", s' = {...n, event:"SPAWN_FIX", fixes:s.fixes+1, phase:"AWAITING_REVIEW", count:0, p2:0, ci:false}},
        all {s.phase=="AWAITING_REVIEW", s.count<2, s' = {...n, event:"clean", count:s.count+1}},
        all {s.phase=="AWAITING_REVIEW", s.count==2, s' = {...n, event:"CI_GREEN", ci:true, phase:"READY_TO_MERGE"}},
        all {s.phase=="READY_TO_MERGE", s' = {...n, event:"MERGE", phase:"MERGED"}},
        s' = {...n, event:"PARK", phase:"PARKED_ON_HUMAN"}
      }
    }
  }
  val inv_safe_merge = s.phase=="MERGED" implies (s.count==2 and s.ci and s.p2==0)
  val inv_no_p2_doom_loop = s.fixes<=1 and (s.phase=="FIX_REQUIRED" implies s.fixes<1)
  val inv_no_point_patch_on_attrition = s.event=="SPAWN_FIX" implies s.priorStreak<2
  val inv_strict_progress = s.budget<s.previous and s.budget>=0
  val inv_parked_not_alerting = s.phase=="PARKED_ON_HUMAN" implies not(s.alert)
  val inv = and {inv_safe_merge, inv_no_p2_doom_loop, inv_no_point_patch_on_attrition, inv_strict_progress, inv_parked_not_alerting}
}
