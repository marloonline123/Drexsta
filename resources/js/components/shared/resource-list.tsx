import { PaginationMeta } from '@/types/global';
import React from 'react';
import Pagination from './pagination';

interface ResourceListProps {
    dataLenght: number;
    filled: React.ReactNode;
    empty: React.ReactNode;
    paginationData?: PaginationMeta;
}
export default function ResourceList({ dataLenght, filled, empty, paginationData }: ResourceListProps) {
    return (
        <div>
            {dataLenght === 0 ? empty : filled}

            {/* Pagination */}
            {paginationData && <Pagination meta={paginationData} />}
        </div>
    );
}
