#include <postgres.h>

PG_MODULE_MAGIC;

void _PG_init(void);
get_relation_info_hook_type prevHook = NULL;
void get_relation_info_callback(PlannerInfo *root, Oid relationObjectId,
							 bool inhparent, RelOptInfo *rel);

void
_PG_init()
{

	DefineCustomStringVariable(
		"pg_invisible_indexes.disable_indexes",
		"List of indexes to hide from planner",
		"These indexes will be hidden from the planner",
		&disableIndexes,
		"",
		PGC_USERSET,
		0,
		checkDisabledIndexes,
		assignDisabledIndexes,
		disabledIndexFilterShow
	);

	if (get_relation_info_hook != execPlantuner)
	{
		prevHook = get_relation_info_hook;
		get_relation_info_hook = get_relation_info_callback;
	}

}

void
get_relation_info_callback(PlannerInfo *root,
							 Oid relationObjectId,
							 bool inhparent,
							 RelOptInfo *rel)
{
	ListCell   *c;

	foreach(c, rel->indexlist)
	{
		IndexOptInfo *info = (IndexOptInfo *) lfirst(l);

		/* If index is in the list of disabled indexes, remove it from the list */
		rel->indexlist = list_delete_ptr(rel->indexlist, info);

	}

}
