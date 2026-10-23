#include <linux/rtnetlink.h>
#include <stddef.h>
_Static_assert(sizeof(struct tcmsg)==20,"tcmsg size");
_Static_assert(offsetof(struct tcmsg,tcm_ifindex)==4,"index offset");
_Static_assert(offsetof(struct tcmsg,tcm_handle)==8,"handle offset");
_Static_assert(offsetof(struct tcmsg,tcm_parent)==12,"parent offset");
_Static_assert(offsetof(struct tcmsg,tcm_info)==16,"info offset");
_Static_assert(TCA_KIND==1 && RTM_NEWQDISC==36 && RTM_GETQDISC==38,"queue IDs");
int main(void) {return 0;}

#include <linux/pkt_sched.h>
_Static_assert(sizeof(struct tc_tbf_qopt)==36,"TBF parameters size");
_Static_assert(offsetof(struct tc_tbf_qopt,limit)==24,"TBF backlog offset");
_Static_assert(offsetof(struct tc_ratespec,rate)==8,"TBF rate offset");
_Static_assert(TCA_TBF_RATE64==4 && TCA_TBF_BURST==6,"TBF attribute IDs");
