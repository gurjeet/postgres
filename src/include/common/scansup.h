/*-------------------------------------------------------------------------
 *
 * scansup.h
 *		Declarations for helper functions used for scanner rule verification
 *
 * Portions Copyright (c) 2022-2023, PostgreSQL Global Development Group
 *
 * src/include/common/scansup.h
 *
 *-------------------------------------------------------------------------
 */
#ifndef COMMON_SCANSUP_H
#define COMMON_SCANSUP_H

extern bool validNamedOperator(const char *name, bool need_delimiters);
extern bool validIdentifier(const char *name);

#endif							/* COMMON_SCANSUP_H */
